#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Read-only diagnostic: shows EVERY field Qualys's Host Asset search returns
 * for a few agent hosts - the full record, not just the subset
 * scripts/sync_agent_inventory.php asks for (QualysApiClient::INVENTORY_FIELDS).
 *
 * Added 2026-12-01 to see what else the nightly inventory call could store
 * for no extra calls - first wanted: last logged-on user, and make, model,
 * CPU, RAM and BIOS - before anything is built on field names taken from
 * Qualys's docs rather than this subscription's live data. Which fields
 * come back populated depends on the subscription and on each host's OS,
 * so by default one Windows, one macOS and one Linux host are picked.
 *
 * Output per host: the record's size, the fields that look like what's
 * wanted (FIELDS_OF_INTEREST), then the whole record with long lists
 * (software, open ports, detections, ...) cut to a count and their first
 * entry. Top-level sections the sync doesn't ask for today are marked "*".
 * The full raw response is also written to a file (mode 0600, --out-dir,
 * default the system temp dir) to keep for future use.
 *
 * Costs ONE Host Asset search (QPS) call, which the VM API's
 * 25-per-endpoint-per-day limit doesn't cover.
 *
 * Does not write to the database (only the API call log, like every other
 * script that calls Qualys).
 *
 * Usage:
 *   php scripts/diagnose_hostasset_fields.php                       # one Windows, one macOS, one Linux agent host
 *   php scripts/diagnose_hostasset_fields.php --host-id=42318343    # qweb host ids (assets.qualys_host_id), up to 5
 *   php scripts/diagnose_hostasset_fields.php --out-dir=/root
 */

require_once __DIR__ . '/../src/bootstrap.php';
require_once __DIR__ . '/lib/QualysApiClient.php';

use VulnDash\Lib\ApiCallLogRepository;
use VulnDash\Lib\Config;
use VulnDash\Lib\Database;
use VulnDash\Scripts\QualysApiClient;

$usage = "Usage: php scripts/diagnose_hostasset_fields.php [--host-id=<id[,id,...]>] [--out-dir=<dir>]\n";

const MAX_HOSTS   = 5;
const TRUNCATE_AT = 160;

// Top-level <HostAsset> sections the inventory sync asks for today - kept by
// hand in step with QualysApiClient::INVENTORY_FIELDS, or the "*" marking
// will be wrong.
const SYNCED_SECTIONS = ['id', 'qwebHostId', 'agentInfo', 'account', 'software', 'dnsHostName', 'fqdn',
    'lastLoggedOnUser', 'manufacturer', 'model', 'totalMemory', 'biosDescription', 'processor', 'networkInterface'];

// Matched case-insensitively against each field's full path, so a field
// with an unexpected name (or nested somewhere unexpected) is still found.
const FIELDS_OF_INTEREST = '/(logged|manufacturer|model|processor|cpu|memory|bios|serial|uuid|hardware|macaddress)/i';

$options = getopt('', ['host-id:', 'out-dir:', 'help']);
if (isset($options['help'])) {
    fwrite(STDOUT, $usage);
    exit(0);
}

$outDir = isset($options['out-dir']) ? rtrim((string)$options['out-dir'], '/') : rtrim(sys_get_temp_dir(), '/');
if (!is_dir($outDir) || !is_writable($outDir)) {
    fwrite(STDERR, "--out-dir {$outDir} isn't a writable directory.\n");
    exit(1);
}

if (isset($options['host-id'])) {
    $hostIds = array_values(array_unique(array_filter(
        array_map(static fn(string $v): int => (int)trim($v), explode(',', (string)$options['host-id'])),
        static fn(int $v): bool => $v > 0
    )));
    if ($hostIds === []) {
        fwrite(STDERR, "--host-id needs at least one numeric qweb host id.\n" . $usage);
        exit(1);
    }
    if (count($hostIds) > MAX_HOSTS) {
        fwrite(STDERR, 'At most ' . MAX_HOSTS . " host ids - this is for inspecting fields, not pulling data.\n");
        exit(1);
    }
} else {
    // One host per OS family, the most recently scanned of each. A family
    // with no agent host is just skipped.
    $pick = Database::getConnection()->prepare(
        "SELECT qualys_host_id, hostname, os
           FROM assets
          WHERE is_active = 1 AND tracking_method LIKE '%AGENT%' AND os LIKE :pattern
          ORDER BY last_scan_date IS NULL, last_scan_date DESC
          LIMIT 1"
    );
    $hostIds = [];
    foreach (['Windows' => '%Windows%', 'macOS' => '%mac%', 'Linux' => '%Linux%'] as $family => $pattern) {
        $pick->execute(['pattern' => $pattern]);
        $row = $pick->fetch(\PDO::FETCH_ASSOC);
        $pick->closeCursor();
        if ($row === false) {
            fwrite(STDOUT, "No active {$family} agent host found - skipped.\n");
            continue;
        }
        $hostIds[] = (int)$row['qualys_host_id'];
        fwrite(STDOUT, "{$family}: " . ($row['hostname'] ?? '(no hostname)') . " (qweb host id {$row['qualys_host_id']}, {$row['os']})\n");
    }
    $hostIds = array_values(array_unique($hostIds));
    if ($hostIds === []) {
        fwrite(STDERR, "No active agent hosts found to pick automatically - pass --host-id=<qualys_host_id>.\n");
        exit(1);
    }
}

$client = new QualysApiClient(
    (string)Config::get('qualys.api_base_url'),
    (string)Config::get('qualys.username'),
    (string)Config::get('qualys.password'),
    (string)(Config::get('qualys.api_version') ?? '4.0')
);

/** Single-line, length-capped rendering of a leaf value. */
function hadiag_leaf(string $value): string
{
    $text = trim((string)preg_replace('/\s+/', ' ', $value));
    return mb_strlen($text) > TRUNCATE_AT ? mb_substr($text, 0, TRUNCATE_AT) . '...(truncated, ' . mb_strlen($text) . ' chars)' : $text;
}

/**
 * Every leaf under $el as path => value, taking only the first entry of a
 * repeated element - enough to find a field, without a host's thousand
 * software entries.
 *
 * @return array<string, string>
 */
function hadiag_leaves(\SimpleXMLElement $el, string $prefix = ''): array
{
    $out = [];
    $seen = [];
    foreach ($el->children() as $name => $child) {
        if (isset($seen[$name])) {
            continue;
        }
        $seen[$name] = true;
        $path = $prefix === '' ? $name : "{$prefix}.{$name}";
        if ($child->count() > 0) {
            $out += hadiag_leaves($child, $path);
        } else {
            $out[$path] = (string)$child;
        }
    }
    return $out;
}

/**
 * Prints $el's tree. A repeated element is shown once, with how many there
 * are, so a list reads as "HostAssetSoftware x 812" plus one sample.
 */
function hadiag_print(\SimpleXMLElement $el, string $indent, bool $topLevel): void
{
    $counts = [];
    foreach ($el->children() as $name => $_) {
        $counts[$name] = ($counts[$name] ?? 0) + 1;
    }
    $printed = [];
    foreach ($el->children() as $name => $child) {
        if (isset($printed[$name])) {
            continue;
        }
        $printed[$name] = true;
        $mark = $topLevel && !in_array($name, SYNCED_SECTIONS, true) ? '*' : ' ';
        $label = $counts[$name] > 1 ? "{$name} x {$counts[$name]} (first shown)" : $name;
        if ($child->count() > 0) {
            fwrite(STDOUT, "{$indent}{$mark} {$label}:\n");
            hadiag_print($child, $indent . '    ', false);
        } else {
            fwrite(STDOUT, "{$indent}{$mark} {$label}: " . hadiag_leaf((string)$child) . "\n");
        }
    }
}

// Set rather than exit()ing inside the catch: exit() skips the finally below,
// which would silently drop the API call log.
$exitCode = 0;

try {
    fwrite(STDOUT, 'Querying the Qualys Host Asset search (QPS) for host id(s) ' . implode(', ', $hostIds)
        . " - 1 call, outside the VM API's daily limit.\n");
    $raw = $client->fetchHostAssetsRawXmlByIds($hostIds);

    $path = $outDir . '/hostasset_full_' . date('Ymd_His') . '.xml';
    if (file_put_contents($path, $raw) !== false) {
        @chmod($path, 0600);
        fwrite(STDOUT, "Full raw response saved to {$path} (" . number_format(strlen($raw)) . " bytes)\n");
    } else {
        fwrite(STDERR, "Warning: couldn't save the raw response to {$path}\n");
    }

    $prevLibxml = libxml_use_internal_errors(true);
    $xml = simplexml_load_string($raw, \SimpleXMLElement::class, LIBXML_NOCDATA);
    libxml_clear_errors();
    libxml_use_internal_errors($prevLibxml);
    if ($xml === false) {
        throw new \RuntimeException('The response was not XML. Start of it: ' . hadiag_leaf(strip_tags(mb_substr($raw, 0, 600))));
    }
    $code = trim((string)($xml->responseCode ?? ''));
    if ($code !== 'SUCCESS') {
        throw new \RuntimeException('Qualys Host Asset search returned ' . ($code !== '' ? $code : 'no responseCode')
            . (isset($xml->responseErrorDetails) ? ': ' . hadiag_leaf((string)$xml->responseErrorDetails->asXML()) : ''));
    }

    $assets = isset($xml->data->HostAsset) ? iterator_to_array($xml->data->HostAsset, false) : [];
    $returned = [];
    $bytes = [];
    foreach ($assets as $asset) {
        $qweb = (int)$asset->qwebHostId;
        $returned[] = $qweb;
        $size = strlen((string)$asset->asXML());
        $bytes[] = $size;
        fwrite(STDOUT, "\n=== Host " . $qweb . ' - ' . trim((string)($asset->name ?? '')) . ' (' . trim((string)($asset->os ?? '')) . ') - record '
            . number_format($size) . " bytes ===\n");

        fwrite(STDOUT, "\n  Fields of interest (logged-on user, make/model, CPU, RAM, BIOS, serial/UUID):\n");
        $found = false;
        foreach (hadiag_leaves($asset) as $leafPath => $value) {
            if (preg_match(FIELDS_OF_INTEREST, $leafPath) === 1) {
                fwrite(STDOUT, "    {$leafPath}: " . (trim($value) !== '' ? hadiag_leaf($value) : '(empty)') . "\n");
                $found = true;
            }
        }
        if (!$found) {
            fwrite(STDOUT, "    (none returned for this host)\n");
        }

        fwrite(STDOUT, "\n  Full record (* = section the inventory sync doesn't ask for today):\n");
        hadiag_print($asset, '  ', true);
    }

    $missing = array_diff($hostIds, $returned);
    if ($missing !== []) {
        fwrite(STDOUT, "\nNot returned by Qualys: " . implode(', ', $missing) . " - not a Host Asset this API user can see.\n");
    }
    if ($bytes !== []) {
        $avg = array_sum($bytes) / count($bytes);
        fwrite(STDOUT, "\nAverage full record: " . number_format($avg) . ' bytes - about ' . number_format($avg * 10000 / 1048576)
            . " MB a night at 10,000 hosts if every section were pulled (the sync asks for a subset).\n");
    }
    fwrite(STDOUT, "\nQualys API calls made this run: " . count($client->getCallLog()) . "\n");
} catch (\RuntimeException $e) {
    fwrite(STDERR, "Not completed: {$e->getMessage()}\n");
    $exitCode = 1;
} finally {
    try {
        ApiCallLogRepository::recordCalls($client->getCallLog());
    } catch (\Throwable $logError) {
        fwrite(STDERR, 'Warning: failed to persist API call log: ' . $logError->getMessage() . "\n");
    }
}

exit($exitCode);
