#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Read-only diagnostic: can a daily agent-inventory sync (agent info,
 * accounts, installed software from POST /qps/rest/2.0/search/am/hostasset)
 * scale to 10,000 hosts? Added 2026-11-29, after
 * scripts/probe_qps_rate_limit.php showed the 25/day licence limit doesn't
 * apply to QPS. Answers the two things that decide the per-day cost:
 *
 *   1. Does a "changed since" filter shrink the daily pull? Counts the
 *      agent-scope hosts in total, then those whose informationGatheredUpdated
 *      and those whose updated date is within --since-hours (both are
 *      documented searchable date fields). If either is well below the total,
 *      a daily run only needs those hosts. If both are close to the total -
 *      e.g. because every agent scan bumps them - every host is pulled daily.
 *
 *   2. Does ?fields= cut the record down to what we'd store? Fetches one
 *      host's record in full and with --fields in several forms (default
 *      id,qwebHostId,agentInfo,account,software), and compares which sections
 *      come back and the size. The full record carries a vuln section
 *      (~45% of it on the first host checked) that duplicates Host List
 *      Detection.
 *
 * Then projects both onto 10,000 hosts. Eight QPS calls: three counts and
 * five single-host searches (the full record plus four ?fields= forms - see
 * part 2 below). Every search response is saved (mode 0600, --out-dir).
 * Does not write to the database (only the API call log).
 *
 * Usage:
 *   php scripts/diagnose_hostasset_scaling.php
 *   php scripts/diagnose_hostasset_scaling.php --host-id=41742171 --since-hours=24
 *   php scripts/diagnose_hostasset_scaling.php --fields=id,qwebHostId,agentInfo,account
 */

require_once __DIR__ . '/../src/bootstrap.php';
require_once __DIR__ . '/lib/QualysApiClient.php';

use VulnDash\Lib\ApiCallLogRepository;
use VulnDash\Lib\Config;
use VulnDash\Lib\Database;
use VulnDash\Scripts\QualysApiClient;

const TARGET_HOSTS = 10000;
const HOSTS_PER_CALL = 100;

$usage = "Usage: php scripts/diagnose_hostasset_scaling.php [--host-id=<qualys_host_id>] [--since-hours=<n, default 24>] [--fields=<comma list>] [--out-dir=<dir>]\n";
$options = getopt('', ['host-id:', 'since-hours:', 'fields:', 'out-dir:', 'help']);
if (isset($options['help'])) {
    fwrite(STDOUT, $usage);
    exit(0);
}

$sinceHours = isset($options['since-hours']) ? (int)$options['since-hours'] : 24;
if ($sinceHours < 1 || $sinceHours > 24 * 30) {
    fwrite(STDERR, "--since-hours must be between 1 and 720.\n");
    exit(1);
}
$fields = isset($options['fields']) ? trim((string)$options['fields']) : 'id,qwebHostId,agentInfo,account,software';
if (preg_match('/^[A-Za-z0-9_.,]+$/', $fields) !== 1) {
    fwrite(STDERR, "--fields must be a comma-separated list of field names.\n");
    exit(1);
}
$outDir = isset($options['out-dir']) ? rtrim((string)$options['out-dir'], '/') : rtrim(sys_get_temp_dir(), '/');
if (!is_dir($outDir) || !is_writable($outDir)) {
    fwrite(STDERR, "--out-dir {$outDir} isn't a writable directory.\n");
    exit(1);
}

if (isset($options['host-id'])) {
    $hostId = (int)$options['host-id'];
    if ($hostId <= 0) {
        fwrite(STDERR, "--host-id needs a numeric qweb host id.\n" . $usage);
        exit(1);
    }
} else {
    // Same pick as diagnose_host_raw.php / diagnose_hostasset_raw.php.
    $row = Database::getConnection()->query(
        "SELECT qualys_host_id, hostname FROM assets
          WHERE is_active = 1 AND tracking_method LIKE '%AGENT%'
          ORDER BY last_scan_date IS NULL, last_scan_date DESC LIMIT 1"
    )->fetch(\PDO::FETCH_ASSOC);
    if ($row === false) {
        fwrite(STDERR, "No active agent-tracked asset found to pick automatically - pass --host-id=<qualys_host_id>.\n");
        exit(1);
    }
    $hostId = (int)$row['qualys_host_id'];
    fwrite(STDOUT, 'Sample host: ' . ($row['hostname'] ?? '(no hostname)') . " (qweb host id {$hostId}) - pass --host-id to pick another.\n");
}

$client = new QualysApiClient(
    (string)Config::get('qualys.api_base_url'),
    (string)Config::get('qualys.username'),
    (string)Config::get('qualys.password'),
    (string)(Config::get('qualys.api_version') ?? '4.0')
);

$scopeTag = Config::get('qualys.agent_scope_tag') !== null ? (string)Config::get('qualys.agent_scope_tag') : '';
$scope = $scopeTag !== '' ? [['tagName', 'EQUALS', $scopeTag]] : [];

/** Parses a QPS response, throwing on non-XML or a non-SUCCESS responseCode. */
function qps_xml(string $raw, string $what): \SimpleXMLElement
{
    $prev = libxml_use_internal_errors(true);
    $xml = simplexml_load_string($raw, \SimpleXMLElement::class, LIBXML_NOCDATA);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);
    if ($xml === false) {
        throw new \RuntimeException("{$what}: response wasn't XML - " . mb_substr(trim((string)preg_replace('/\s+/', ' ', strip_tags($raw))), 0, 160));
    }
    $code = trim((string)($xml->responseCode ?? ''));
    if ($code !== 'SUCCESS') {
        $detail = trim((string)($xml->responseErrorDetails->errorMessage ?? ''));
        throw new \RuntimeException("{$what}: Qualys returned " . ($code !== '' ? $code : 'no responseCode') . ($detail !== '' ? " - {$detail}" : ''));
    }
    return $xml;
}

function fmt_bytes(float $n): string
{
    return $n >= 1073741824 ? number_format($n / 1073741824, 1) . ' GB'
        : ($n >= 1048576 ? number_format($n / 1048576, 1) . ' MB'
        : ($n >= 1024 ? number_format($n / 1024, 1) . ' KB' : (int)$n . ' B'));
}

/** Section name => [entries or null, bytes, has content] for one HostAsset. */
function sections(\SimpleXMLElement $asset): array
{
    $out = [];
    foreach ($asset->children() as $name => $child) {
        $entries = isset($child->list) ? $child->list->children()->count() : null;
        $hasContent = $entries !== null ? $entries > 0 : ($child->count() > 0 || trim((string)$child) !== '');
        $out[$name] = [$entries, strlen((string)$child->asXML()), $hasContent];
    }
    return $out;
}

// Set rather than exit()ing inside the catch: exit() skips the finally below,
// which would silently drop the API call log.
$exitCode = 0;

try {
    // --- 1. How much of the estate changes per day ---------------------------
    $since = gmdate('Y-m-d\TH:i:s\Z', time() - $sinceHours * 3600);
    $counts = [];
    foreach ([
        'total'                      => $scope,
        'informationGatheredUpdated' => array_merge($scope, [['informationGatheredUpdated', 'GREATER', $since]]),
        'updated'                    => array_merge($scope, [['updated', 'GREATER', $since]]),
    ] as $label => $criteria) {
        try {
            $xml = qps_xml($client->countHostAssetsRaw($criteria), "count ({$label})");
            $counts[$label] = (int)$xml->count;
        } catch (\RuntimeException $e) {
            // A filter Qualys rejects is itself an answer, so carry on.
            $counts[$label] = null;
            fwrite(STDOUT, "  {$e->getMessage()}\n");
        }
    }

    fwrite(STDOUT, "\n1. Hosts changed in the last {$sinceHours}h (agent scope" . ($scopeTag !== '' ? " \"{$scopeTag}\"" : '') . ")\n");
    $total = $counts['total'];
    fwrite(STDOUT, '   total hosts:                         ' . ($total ?? 'failed') . "\n");
    foreach (['informationGatheredUpdated', 'updated'] as $label) {
        $n = $counts[$label];
        fwrite(STDOUT, sprintf("   %-36s %s\n", "{$label} in the last {$sinceHours}h:",
            $n === null ? 'filter rejected' : $n . ($total ? sprintf(' (%.0f%%)', 100 * $n / $total) : '')));
    }

    // --- 2. Full record vs ?fields= -----------------------------------------
    // The first live run (no slash, commas sent as %2C) matched 0 hosts with
    // ?fields= while the same search without it matched the host, so this
    // tries the variants Qualys's own example differs on, side by side.
    $byHost = [['qwebHostId', 'EQUALS', (string)$hostId]];
    $variants = [
        'full'                      => [null, false, true],
        'fields, slash, plain ,'    => [$fields, true, false],
        'fields, no slash, plain ,' => [$fields, false, false],
        'fields, slash, %2C'        => [$fields, true, true],
        'id,qwebHostId, slash'      => ['id,qwebHostId', true, false],
    ];
    $records = [];
    $stamp = date('Ymd_His');
    $n = 0;
    foreach ($variants as $label => [$fieldList, $slash, $encode]) {
        $n++;
        $raw = $client->searchHostAssetsRaw($byHost, 1, $fieldList, $slash, $encode);
        $path = $outDir . "/hostasset_{$stamp}_{$n}.xml";
        if (file_put_contents($path, $raw) !== false) {
            @chmod($path, 0600);
        }
        try {
            $xml = qps_xml($raw, "search ({$label})");
        } catch (\RuntimeException $e) {
            $records[$label] = ['error' => $e->getMessage(), 'path' => $path];
            continue;
        }
        $asset = $xml->data->HostAsset[0] ?? null;
        $records[$label] = $asset === null
            ? ['error' => 'SUCCESS but ' . trim((string)($xml->count ?? '?')) . ' records', 'path' => $path]
            : ['bytes' => strlen((string)$asset->asXML()), 'sections' => sections($asset), 'path' => $path];
    }

    fwrite(STDOUT, "\n2. One host's record, in full and restricted with ?fields= (requested: {$fields})\n");
    foreach ($records as $label => $r) {
        fwrite(STDOUT, sprintf("   %-27s %s  [%s]\n", $label . ':', isset($r['error']) ? $r['error'] : fmt_bytes($r['bytes']) . ', sections: ' . implode(', ', array_keys($r['sections'])), $r['path']));
    }
    if (!isset($records['full']['bytes'])) {
        throw new \RuntimeException('the unrestricted search returned no record for qweb host id ' . $hostId . ' - pick another host with --host-id.');
    }
    $full = $records['full'];

    // A form only counts if every section --fields asked for came back with
    // something in it. The first live run with whole-section names
    // (agentInfo,account,software) returned an empty <agentInfo/> and no
    // account or software at all - a 112-byte "record" that would have
    // projected nonsense. A leaf path (agentInfo.agentVersion) counts for its
    // top-level section (agentInfo).
    $requestedSections = array_values(array_unique(array_map(
        static fn(string $f): string => explode('.', $f)[0],
        array_filter(explode(',', $fields), static fn(string $f): bool => $f !== '')
    )));
    $missingFrom = static function (array $r) use ($requestedSections): array {
        $missing = [];
        foreach ($requestedSections as $name) {
            $s = $r['sections'][$name] ?? null;
            if ($s === null || !$s[2]) {
                $missing[] = $name;
            }
        }
        return $missing;
    };

    // Smallest form asking for the full --fields list that came back with
    // every requested section filled, if any. The id,qwebHostId form only
    // checks the syntax - it isn't what a sync would store, so it never sets
    // the projection.
    $best = null;
    foreach ($records as $label => $r) {
        if (isset($r['bytes']) && str_starts_with($label, 'fields,')) {
            $missing = $missingFrom($r);
            if ($missing !== []) {
                fwrite(STDOUT, "   \"{$label}\" came back without: " . implode(', ', $missing) . " - not counted.\n");
                continue;
            }
        }
        if (str_starts_with($label, 'fields,') && isset($r['bytes']) && ($best === null || $r['bytes'] < $records[$best]['bytes'])) {
            $best = $label;
        }
    }
    $restricted = $best !== null && $records[$best]['bytes'] < $full['bytes'] * 0.9;

    fwrite(STDOUT, sprintf("\n   %-26s %14s %14s\n", 'section', 'full', $best ?? 'restricted'));
    $limitedSections = $best !== null ? $records[$best]['sections'] : [];
    foreach ($full['sections'] + $limitedSections as $name => $_) {
        $cell = static function (?array $s): string {
            if ($s === null) {
                return 'absent';
            }
            [$entries, $bytes] = $s;
            return ($entries !== null ? "{$entries} / " : '') . fmt_bytes($bytes);
        };
        fwrite(STDOUT, sprintf("   %-26s %14s %14s\n", $name, $cell($full['sections'][$name] ?? null), $best !== null ? $cell($limitedSections[$name] ?? null) : '-'));
    }
    fwrite(STDOUT, '   => ' . ($restricted
        ? "?fields= DOES cut the record down (\"{$best}\" form)."
        : ($best === null ? 'no ?fields= form returned every requested section - the restriction isn\'t usable as sent. Try leaf paths, e.g. --fields=id,qwebHostId,agentInfo.agentVersion,software.list.HostAssetSoftware.name' : '?fields= made little or no difference - Qualys looks to ignore it.')) . "\n");
    $limited = $restricted ? $records[$best] : null;

    // --- 3. Projection to 10,000 hosts --------------------------------------
    $perHost = $limited !== null ? $limited['bytes'] : $full['bytes'];
    $changedShare = null;
    foreach (['informationGatheredUpdated', 'updated'] as $label) {
        if ($counts[$label] !== null && $total) {
            $share = $counts[$label] / $total;
            $changedShare = $changedShare === null ? $share : min($changedShare, $share);
        }
    }
    $fullCalls = (int)ceil(TARGET_HOSTS / HOSTS_PER_CALL);
    fwrite(STDOUT, "\n3. Projected to " . number_format(TARGET_HOSTS) . ' hosts, ' . HOSTS_PER_CALL . " per call, at this host's record size (" . fmt_bytes($perHost) . "/host)\n");
    fwrite(STDOUT, "   every host, daily:      {$fullCalls} calls, " . fmt_bytes($perHost * TARGET_HOSTS) . "/day\n");
    if ($changedShare !== null) {
        $changed = (int)ceil(TARGET_HOSTS * $changedShare);
        fwrite(STDOUT, sprintf("   changed hosts only:     %d calls, %s/day (%.0f%% of hosts, the smaller of the two filters)\n",
            (int)ceil($changed / HOSTS_PER_CALL), fmt_bytes($perHost * $changed), 100 * $changedShare));
        fwrite(STDOUT, "   That's a best case: whether that filter's date moves on every software change is a separate question.\n");
    }
    fwrite(STDOUT, "   One host's size varies a lot by OS (software lists run from ~150 to ~2,000 packages) - try --host-id on a large Linux host for the upper bound.\n");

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
