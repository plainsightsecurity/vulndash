#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Read-only diagnostic: shows the full Qualys Host Asset record
 * (POST /qps/rest/2.0/search/am/hostasset) for a host - the agent's
 * inventory that the Qualys UI shows under Installed Software, Open Ports,
 * Network Information and System/Agent Summary. None of it is in the VM host
 * pulls the sync makes (Host List / Host List Detection - see
 * diagnose_host_raw.php), so collecting it would mean new calls on the QPS
 * counter. Added 2026-11-29 to measure that before deciding: which sections
 * come back by default, how big one host's record is (software lists run to
 * thousands of entries), and what rate-limit headers Qualys sends for QPS.
 *
 * Sends the same request resolveAssetViewIdsByHostIds() already sends (a
 * qwebHostId IN search), so the size per host here is what a batched
 * inventory sync would pay.
 *
 * Output: every top-level HostAsset field. A <list> section (software,
 * openPort, networkInterface, volume, ...) shows its entry count, its size
 * and its first few entries rather than all of them; then a size table per
 * section. The full raw response is saved to a file (mode 0600, --out-dir,
 * default the system temp dir).
 *
 * One QPS call. Does not write to the database (only the API call log, like
 * every other script that calls Qualys).
 *
 * Usage:
 *   php scripts/diagnose_hostasset_raw.php                      # most recently scanned active agent host
 *   php scripts/diagnose_hostasset_raw.php --host-id=40658482   # qweb host id (assets.qualys_host_id)
 *   php scripts/diagnose_hostasset_raw.php --sample=10 --out-dir=/root
 */

require_once __DIR__ . '/../src/bootstrap.php';
require_once __DIR__ . '/lib/QualysApiClient.php';

use VulnDash\Lib\ApiCallLogRepository;
use VulnDash\Lib\Config;
use VulnDash\Lib\Database;
use VulnDash\Scripts\QualysApiClient;

$usage = "Usage: php scripts/diagnose_hostasset_raw.php [--host-id=<id[,id,...]>] [--sample=<entries per list, default 3>] [--out-dir=<dir>]\n";

const MAX_HOSTS   = 5;
const TRUNCATE_AT = 160;

$options = getopt('', ['host-id:', 'sample:', 'out-dir:', 'help']);
if (isset($options['help'])) {
    fwrite(STDOUT, $usage);
    exit(0);
}

$sample = isset($options['sample']) ? max(0, (int)$options['sample']) : 3;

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
    // Same pick as diagnose_host_raw.php: tracking_method holds whichever
    // raw spelling the last pull wrote, so match loosely.
    $row = Database::getConnection()->query(
        "SELECT qualys_host_id, hostname, tracking_method, last_scan_date
           FROM assets
          WHERE is_active = 1 AND tracking_method LIKE '%AGENT%'
          ORDER BY last_scan_date IS NULL, last_scan_date DESC
          LIMIT 1"
    )->fetch(\PDO::FETCH_ASSOC);
    if ($row === false) {
        fwrite(STDERR, "No active agent-tracked asset found to pick automatically - pass --host-id=<qualys_host_id>.\n");
        exit(1);
    }
    $hostIds = [(int)$row['qualys_host_id']];
    fwrite(STDOUT, "No --host-id given - using the most recently scanned active agent host: "
        . ($row['hostname'] ?? '(no hostname)') . " (qweb host id {$row['qualys_host_id']}, last scan " . ($row['last_scan_date'] ?? 'never') . ")\n");
}

$client = new QualysApiClient(
    (string)Config::get('qualys.api_base_url'),
    (string)Config::get('qualys.username'),
    (string)Config::get('qualys.password'),
    (string)(Config::get('qualys.api_version') ?? '4.0')
);

/** Single-line, length-capped rendering of a value. */
function diag_text(string $value): string
{
    $text = trim((string)preg_replace('/\s+/', ' ', $value));
    return mb_strlen($text) > TRUNCATE_AT ? mb_substr($text, 0, TRUNCATE_AT) . '...(truncated)' : $text;
}

/** One list entry as "field=value, field=value", nested elements flattened with dots. */
function diag_flatten(\SimpleXMLElement $el, string $prefix = ''): array
{
    $parts = [];
    foreach ($el->children() as $name => $child) {
        $key = $prefix . $name;
        if ($child->count() > 0) {
            $parts = array_merge($parts, diag_flatten($child, $key . '.'));
        } else {
            $parts[] = $key . '=' . trim((string)$child);
        }
    }
    return $parts;
}

/** A section's entries when it's a QPS <section><list><Item/>...</list></section>, else null. */
function diag_list_entries(\SimpleXMLElement $el): ?array
{
    if (!isset($el->list)) {
        return null;
    }
    return iterator_to_array($el->list->children(), false);
}

function diag_bytes(int $n): string
{
    return $n >= 1048576 ? number_format($n / 1048576, 1) . ' MB' : ($n >= 1024 ? number_format($n / 1024, 1) . ' KB' : $n . ' B');
}

// Set rather than exit()ing inside the catch: exit() skips the finally below,
// which would silently drop the API call log.
$exitCode = 0;

try {
    fwrite(STDOUT, 'Querying Qualys Host Asset search (/qps/rest/2.0/search/am/hostasset) for host id(s) ' . implode(', ', $hostIds) . " - 1 QPS call.\n");

    $rawXml = $client->fetchHostAssetRawXmlByHostIds($hostIds);
    $stats = $client->getLastResponseStats();

    $path = $outDir . '/hostasset_raw_' . date('Ymd_His') . '.xml';
    if (file_put_contents($path, $rawXml) !== false) {
        @chmod($path, 0600);
        fwrite(STDOUT, "Full raw response saved to {$path}\n");
    } else {
        fwrite(STDERR, "Warning: couldn't save the raw response to {$path}\n");
    }
    fwrite(STDOUT, 'Response: ' . diag_bytes(strlen($rawXml))
        . ($stats !== null ? ", {$stats['duration_sec']}s" : '') . "\n");

    $prevLibxml = libxml_use_internal_errors(true);
    $xml = simplexml_load_string($rawXml, \SimpleXMLElement::class, LIBXML_NOCDATA);
    libxml_clear_errors();
    libxml_use_internal_errors($prevLibxml);
    if ($xml === false) {
        $snippet = trim((string)preg_replace('/\s+/', ' ', strip_tags(mb_substr($rawXml, 0, 600))));
        throw new \RuntimeException('Response wasn\'t XML. Start of response: ' . mb_substr($snippet, 0, 160));
    }

    $code = trim((string)($xml->responseCode ?? ''));
    fwrite(STDOUT, 'responseCode: ' . ($code !== '' ? $code : '(none)')
        . '  count: ' . trim((string)($xml->count ?? '?'))
        . '  hasMoreRecords: ' . trim((string)($xml->hasMoreRecords ?? '?')) . "\n");
    if ($code !== '' && $code !== 'SUCCESS') {
        $detail = trim((string)($xml->responseErrorDetails->errorMessage ?? ''));
        throw new \RuntimeException("Qualys returned {$code}" . ($detail !== '' ? ": {$detail}" : ''));
    }

    $assets = isset($xml->data->HostAsset) ? iterator_to_array($xml->data->HostAsset, false) : [];
    if ($assets === []) {
        fwrite(STDOUT, 'No HostAsset returned for host id(s) ' . implode(', ', $hostIds) . " - unknown to Asset Management, or not visible to the API user.\n");
    }

    foreach ($assets as $asset) {
        $assetBytes = strlen((string)$asset->asXML());
        fwrite(STDOUT, "\n=== HostAsset " . trim((string)$asset->id) . ' (qweb host id ' . trim((string)$asset->qwebHostId) . ', ' . trim((string)$asset->name) . ') - ' . diag_bytes($assetBytes) . " ===\n");

        $sizes = [];
        foreach ($asset->children() as $name => $child) {
            $bytes = strlen((string)$child->asXML());
            $sizes[$name] = ($sizes[$name] ?? 0) + $bytes;

            $entries = diag_list_entries($child);
            if ($entries !== null) {
                fwrite(STDOUT, "  {$name}: " . count($entries) . ' entr' . (count($entries) === 1 ? 'y' : 'ies') . ' (' . diag_bytes($bytes) . ")\n");
                foreach (array_slice($entries, 0, $sample) as $entry) {
                    fwrite(STDOUT, '      - ' . diag_text(implode(', ', diag_flatten($entry))) . "\n");
                }
                if (count($entries) > $sample && $sample > 0) {
                    fwrite(STDOUT, '      ... ' . (count($entries) - $sample) . " more\n");
                }
                continue;
            }
            if ($child->count() > 0) {
                // Non-list nested object (e.g. agentInfo): small, so shown whole.
                fwrite(STDOUT, "  {$name}: " . diag_text(implode(', ', diag_flatten($child))) . "\n");
                continue;
            }
            fwrite(STDOUT, "  {$name}: " . diag_text((string)$child) . "\n");
        }

        arsort($sizes);
        fwrite(STDOUT, "\n  Size by section (largest first):\n");
        foreach (array_slice($sizes, 0, 10, true) as $name => $bytes) {
            fwrite(STDOUT, sprintf("    %-28s %10s  %4.1f%%\n", $name, diag_bytes($bytes), $assetBytes > 0 ? 100 * $bytes / $assetBytes : 0));
        }
        fwrite(STDOUT, '  At this size, a 100-host batch would be about ' . diag_bytes($assetBytes * 100) . ".\n");
    }

    fwrite(STDOUT, "\nQualys API calls made this run: " . count($client->getCallLog()) . "\n");
    $rateInfo = $client->getLastRateLimitInfo();
    if ($rateInfo !== null && $rateInfo['remaining'] !== null) {
        fwrite(STDOUT, "QPS calls remaining: {$rateInfo['remaining']}" . ($rateInfo['limit'] !== null ? "/{$rateInfo['limit']}" : '') . ($rateInfo['window_sec'] !== null ? " (per {$rateInfo['window_sec']}s window)" : '') . "\n");
    } else {
        fwrite(STDOUT, "Qualys sent no rate-limit headers for this QPS call.\n");
    }
} catch (\RuntimeException $e) {
    // Rate-limit/budget refusals, auth failures and Qualys error bodies all
    // arrive as RuntimeException with a readable message - print that, not a
    // stack trace.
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
