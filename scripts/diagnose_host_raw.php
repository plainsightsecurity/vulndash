#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Read-only diagnostic: shows EVERY field Qualys actually returns for a host
 * on the two host pulls the sync already makes - Host List Detection
 * (sync_host_detections.php) and Host List details=All
 * (reconcile_asset_inventory.php) - not just the subset
 * parseHostDetectionFile() / parseHostListFile() map into the assets and
 * host_detections tables.
 *
 * Added 2026-11 to see which extra agent fields (agent status, last
 * activity, last boot, activation key, serial/hardware UUID, per-detection
 * reopen/ignore/running-kernel flags, ...) come back on this subscription
 * before anything is built on them. Qualys's DTD lists them, but its own
 * sample responses don't show the agent ones, so whether they appear by
 * default - or for agent-tracked hosts at all - is unconfirmed until a real
 * response is looked at. Anything that does come back costs no extra API
 * calls to collect in the sync, because those calls are already being made.
 *
 * Fields the parsers don't currently read are marked "*". That list is
 * kept by hand below (PARSED_HOST_FIELDS / PARSED_DETECTION_FIELDS); if a
 * parser starts reading a new field, update it here too, or the marking
 * will over-report.
 *
 * Costs one Qualys call per endpoint, from the same per-endpoint budget the
 * sync uses. --endpoint limits it to one call if a budget is tight.
 *
 * --show-scores additionally asks for the opt-in score flags (show_qds +
 * show_qds_factors on Host List Detection, show_trurisk +
 * show_trurisk_factors on Host List). Still one call per endpoint - these
 * only change what the response contains - but off by default so the plain
 * run shows exactly what the sync receives today.
 *
 * The full raw response for each endpoint is also written to a file
 * (mode 0600, --out-dir, default the system temp dir) so it can be grepped
 * or shared; the console output truncates long values such as RESULTS.
 *
 * Does not write to the database (only the API call log, like every other
 * script that calls Qualys).
 *
 * Usage:
 *   php scripts/diagnose_host_raw.php                      # most recently scanned active agent host
 *   php scripts/diagnose_host_raw.php --host-id=123456789  # qweb host id (assets.qualys_host_id)
 *   php scripts/diagnose_host_raw.php --host-id=123,456 --endpoint=host_list
 *   php scripts/diagnose_host_raw.php --show-scores --out-dir=/root
 *   php scripts/diagnose_host_raw.php --api-version=5.0
 */

require_once __DIR__ . '/../src/bootstrap.php';
require_once __DIR__ . '/lib/QualysApiClient.php';

use VulnDash\Lib\ApiCallLogRepository;
use VulnDash\Lib\Config;
use VulnDash\Lib\Database;
use VulnDash\Scripts\QualysApiClient;

$usage = "Usage: php scripts/diagnose_host_raw.php [--host-id=<id[,id,...]>] [--endpoint=both|detection|host_list] [--show-scores] [--out-dir=<dir>] [--api-version=<e.g. 5.0>]\n";

const MAX_HOSTS   = 5;
const TRUNCATE_AT = 160;

// What the parsers in QualysApiClient read today - see the docblock above.
const PARSED_HOST_FIELDS = [
    'ID', 'ASSET_ID', 'IP', 'DNS', 'DNS_DATA', 'NETBIOS', 'OS', 'TRACKING_METHOD',
    'LAST_VM_SCANNED_DATE', 'LAST_SCAN_DATETIME', 'LAST_VULN_SCAN_DATETIME',
    'TAGS', 'TAG_LIST', 'DETECTION_LIST',
    'LAST_BOOT', 'FIRST_FOUND_DATE', 'SERIAL_NUMBER', 'HARDWARE_UUID',
];
const PARSED_DETECTION_FIELDS = [
    'QID', 'STATUS', 'TYPE', 'PORT', 'PROTOCOL', 'SSL', 'FIRST_FOUND_DATETIME',
    'LAST_FOUND_DATETIME', 'LAST_FIXED_DATETIME', 'TIMES_FOUND', 'RESULTS',
];

$options = getopt('', ['host-id:', 'endpoint:', 'show-scores', 'out-dir:', 'api-version:', 'help']);
if (isset($options['help'])) {
    fwrite(STDOUT, $usage);
    exit(0);
}

// Checked strictly because it becomes part of the request path (/api/<v>/).
$apiVersion = isset($options['api-version'])
    ? trim((string)$options['api-version'])
    : (string)(Config::get('qualys.api_version') ?? '4.0');
if (preg_match('/^\d+\.\d+$/', $apiVersion) !== 1) {
    fwrite(STDERR, "--api-version must look like 4.0 or 5.0 (got " . var_export($apiVersion, true) . ").\n" . $usage);
    exit(1);
}

$endpoint = isset($options['endpoint']) ? trim((string)$options['endpoint']) : 'both';
if (!in_array($endpoint, ['both', 'detection', 'host_list'], true)) {
    fwrite(STDERR, "--endpoint must be both, detection or host_list.\n" . $usage);
    exit(1);
}

$outDir = isset($options['out-dir']) ? rtrim((string)$options['out-dir'], '/') : rtrim(sys_get_temp_dir(), '/');
if (!is_dir($outDir) || !is_writable($outDir)) {
    fwrite(STDERR, "--out-dir {$outDir} isn't a writable directory.\n");
    exit(1);
}

$showScores = isset($options['show-scores']);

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
    // tracking_method holds Qualys's raw value from whichever pull last wrote
    // the row (e.g. QAGENT from Host List Detection, AGENT once
    // normalizeTrackingMethod() has mapped Host List's 'Cloud Agent'), so
    // match loosely rather than on one spelling.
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
        . ($row['hostname'] ?? '(no hostname)') . " (qweb host id {$row['qualys_host_id']}, tracking_method {$row['tracking_method']}, last scan " . ($row['last_scan_date'] ?? 'never') . ")\n");
}

$client = new QualysApiClient(
    (string)Config::get('qualys.api_base_url'),
    (string)Config::get('qualys.username'),
    (string)Config::get('qualys.password'),
    $apiVersion
);

/** Single-line, length-capped rendering of a leaf value. */
function diag_leaf(string $value): string
{
    $text = trim((string)preg_replace('/\s+/', ' ', $value));
    return mb_strlen($text) > TRUNCATE_AT ? mb_substr($text, 0, TRUNCATE_AT) . '...(truncated, ' . mb_strlen($text) . ' chars)' : $text;
}

/**
 * Prints every child of $el, recursing into nested elements. $parsed marks
 * top-level fields the app already reads; nested fields inherit their
 * parent's marking rather than being judged individually.
 *
 * @param array<int, string>|null $parsed null below the top level
 */
function diag_print_children(\SimpleXMLElement $el, string $indent, ?array $parsed): void
{
    foreach ($el->children() as $name => $child) {
        $mark = $parsed === null ? ' ' : (in_array($name, $parsed, true) ? ' ' : '*');
        if ($name === 'TAGS' || $name === 'TAG_LIST') {
            $names = [];
            foreach ($child->TAG ?? [] as $tag) {
                $names[] = trim((string)($tag->NAME ?? $tag->TAG_ID ?? ''));
            }
            fwrite(STDOUT, "{$indent}{$mark} {$name}: " . count($names) . ' tag(s)' . ($names !== [] ? ': ' . diag_leaf(implode(', ', $names)) : '') . "\n");
            continue;
        }
        // Summarised separately by diag_report() - a real agent host can have
        // hundreds of detections, which would bury the host fields.
        if ($name === 'DETECTION_LIST') {
            fwrite(STDOUT, "{$indent}{$mark} {$name}: " . $child->count() . " detection(s), summarised below\n");
            continue;
        }
        $attrs = [];
        foreach ($child->attributes() as $attrName => $attrValue) {
            $attrs[] = $attrName . '="' . $attrValue . '"';
        }
        $attrText = $attrs !== [] ? ' [' . implode(' ', $attrs) . ']' : '';
        if ($child->count() > 0) {
            fwrite(STDOUT, "{$indent}{$mark} {$name}{$attrText}:\n");
            diag_print_children($child, $indent . '    ', null);
            continue;
        }
        fwrite(STDOUT, "{$indent}{$mark} {$name}{$attrText}: " . diag_leaf((string)$child) . "\n");
    }
}

/** Parses, saves and prints one endpoint's raw response. */
function diag_report(string $label, string $fileTag, string $rawXml, array $hostIds, string $outDir, string $apiVersion): void
{
    fwrite(STDOUT, "\n######## {$label} ########\n");

    if (trim($rawXml) === '') {
        fwrite(STDOUT, "Empty response.\n");
        return;
    }

    $path = $outDir . '/host_raw_' . $fileTag . '_' . date('Ymd_His') . '.xml';
    if (file_put_contents($path, $rawXml) !== false) {
        @chmod($path, 0600);
        fwrite(STDOUT, "Full raw response saved to {$path} (" . number_format(strlen($rawXml)) . " bytes)\n");
    } else {
        fwrite(STDERR, "Warning: couldn't save the raw response to {$path}\n");
    }

    // A version that doesn't exist for this endpoint gets an HTML error page
    // back, not XML - parsed quietly so that's one readable line.
    $prevLibxml = libxml_use_internal_errors(true);
    $xml = simplexml_load_string($rawXml, \SimpleXMLElement::class, LIBXML_NOCDATA);
    libxml_clear_errors();
    libxml_use_internal_errors($prevLibxml);
    if ($xml === false) {
        $snippet = trim((string)preg_replace('/\s+/', ' ', strip_tags(mb_substr($rawXml, 0, 600))));
        fwrite(STDOUT, "Response on /api/{$apiVersion}/ wasn't XML - most likely that API version doesn't exist for this endpoint. Start of response: " . mb_substr($snippet, 0, 160) . "\n");
        return;
    }

    // Qualys reports a bad parameter (e.g. an opt-in flag this version
    // doesn't accept) as a SIMPLE_RETURN body rather than an HTTP error.
    foreach ($xml->xpath('//SIMPLE_RETURN/RESPONSE') ?: [] as $resp) {
        fwrite(STDOUT, 'Qualys returned an error: ' . trim((string)($resp->CODE ?? '')) . ' ' . diag_leaf((string)($resp->TEXT ?? '')) . "\n");
    }

    $hosts = $xml->xpath('//HOST_LIST/HOST') ?: [];
    if ($hosts === []) {
        fwrite(STDOUT, 'No <HOST> returned for host id(s) ' . implode(', ', $hostIds) . " - unknown to this endpoint, or not visible to the API user.\n");
        return;
    }

    foreach ($hosts as $host) {
        fwrite(STDOUT, "\n=== Host " . trim((string)$host->ID) . " ===  (* = not read by the app today)\n");
        diag_print_children($host, '  ', PARSED_HOST_FIELDS);

        $detections = isset($host->DETECTION_LIST->DETECTION) ? iterator_to_array($host->DETECTION_LIST->DETECTION, false) : [];
        if ($detections === []) {
            continue;
        }

        // Which fields appear across ALL of this host's detections, and how
        // often - one sample alone could miss a field that's only present on
        // some detection types (e.g. PORT on network-service checks).
        $fieldCounts = [];
        $sample = null;
        foreach ($detections as $d) {
            $n = 0;
            foreach ($d->children() as $name => $_) {
                $fieldCounts[$name] = ($fieldCounts[$name] ?? 0) + 1;
                $n++;
            }
            if ($sample === null || $n > $sample->count()) {
                $sample = $d;
            }
        }

        fwrite(STDOUT, "\n  Detection fields across all " . count($detections) . " detection(s) on this host:\n");
        foreach ($fieldCounts as $name => $count) {
            $mark = in_array($name, PARSED_DETECTION_FIELDS, true) ? ' ' : '*';
            fwrite(STDOUT, "    {$mark} {$name}: on {$count}/" . count($detections) . "\n");
        }

        fwrite(STDOUT, "\n  Sample detection (the one with the most fields), QID " . trim((string)$sample->QID) . ":\n");
        diag_print_children($sample, '    ', PARSED_DETECTION_FIELDS);
    }
}

// Set rather than exit()ing inside the catch: exit() skips the finally below,
// which would silently drop the API call log.
$exitCode = 0;

try {
    $calls = $endpoint === 'both' ? 2 : 1;
    fwrite(STDOUT, 'Querying Qualys directly (/api/' . $apiVersion . '/) for host id(s) ' . implode(', ', $hostIds)
        . " - {$calls} call(s), from the same per-endpoint budget as the sync"
        . ($showScores ? ', with the opt-in score flags' : '') . ".\n");

    if ($endpoint === 'both' || $endpoint === 'detection') {
        $extra = $showScores ? ['show_qds' => 1, 'show_qds_factors' => 1] : [];
        diag_report('Host List Detection (/fo/asset/host/vm/detection/)', 'detection',
            $client->fetchHostDetectionsRawXmlByIds($hostIds, $extra), $hostIds, $outDir, $apiVersion);
    }

    if ($endpoint === 'both' || $endpoint === 'host_list') {
        $extra = $showScores ? ['show_trurisk' => 1, 'show_trurisk_factors' => 1] : [];
        diag_report('Host List, details=All (/fo/asset/host/)', 'host_list',
            $client->fetchHostListRawXmlByIds($hostIds, $extra), $hostIds, $outDir, $apiVersion);
    }

    fwrite(STDOUT, "\nQualys API calls made this run: " . count($client->getCallLog()) . "\n");
    $rateInfo = $client->getLastRateLimitInfo();
    if ($rateInfo !== null && $rateInfo['remaining'] !== null) {
        fwrite(STDOUT, "Qualys API calls remaining on the last endpoint called: {$rateInfo['remaining']}" . ($rateInfo['limit'] !== null ? "/{$rateInfo['limit']}" : '') . ($rateInfo['window_sec'] !== null ? " (per {$rateInfo['window_sec']}s window)" : '') . "\n");
    }
} catch (\RuntimeException $e) {
    // Rate-limit/budget refusals, auth failures and Qualys error bodies all
    // arrive as RuntimeException with a readable message - print that, not a
    // stack trace.
    fwrite(STDERR, "Not completed: {$e->getMessage()}\n");
    if (!isset($options['api-version'])) {
        fwrite(STDERR, "If this is an endpoint's budget, another API version has its own counter - e.g. add --api-version=5.0\n");
    }
    $exitCode = 1;
} finally {
    try {
        ApiCallLogRepository::recordCalls($client->getCallLog());
    } catch (\Throwable $logError) {
        fwrite(STDERR, 'Warning: failed to persist API call log: ' . $logError->getMessage() . "\n");
    }
}

exit($exitCode);
