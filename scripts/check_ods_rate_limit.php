#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Finds out whether Qualys rate-limits the Cloud Agent on-demand scan
 * endpoint (POST /qps/rest/1.0/ods/ca/agentasset), and if so what the limit is.
 *
 * Why this exists: process_scan_requests.php budgets that endpoint at 25 calls
 * per 24h. That figure was carried over from the fo API (/api/x.0/), where
 * Qualys reports it in X-RateLimit-* headers. Qualys documents no call limit
 * for the on-demand scan API, says its API limits apply to the VM/PC API
 * rather than app APIs such as Cloud Agent, and the portal docs quote a
 * default of 15,000 on-demand *scans* a day. So the 25 is an assumption until
 * this script shows otherwise.
 *
 * Two parts:
 *
 * 1. Always (no API call): reports what qualys_api_call_log already holds for
 *    the endpoint. QualysApiClient logs X-RateLimit-Limit/-Remaining for every
 *    QPS call, so if past sends carried those headers, they're already here.
 *
 * 2. With --send --asset=<hostname or assets.id>: launches ONE real on-demand
 *    scan on that single asset, exactly as the worker does (same scan type,
 *    same tagName guard, id EQUALS that one asset), and prints the HTTP status,
 *    EVERY response header verbatim, the response body and a verdict. The
 *    call is written to qualys_api_call_log, so the worker's pacing counts it
 *    like any other send. It takes the worker's lock, so the two never overlap.
 *
 *    If a limit does exist, this uses one call from it. Run it just after a
 *    worker send, not just before one.
 *
 * Usage:
 *   php scripts/check_ods_rate_limit.php                              # log report only
 *   php scripts/check_ods_rate_limit.php --send --asset=pentest       # one real scan
 *   php scripts/check_ods_rate_limit.php --send --asset=1234          # by assets.id
 *   php scripts/check_ods_rate_limit.php --send --asset=pentest --scan=Inventory_Scan
 */

require_once __DIR__ . '/../src/bootstrap.php';

use VulnDash\Lib\ApiCallLogRepository;
use VulnDash\Lib\Config;
use VulnDash\Lib\Database;
use VulnDash\Lib\ScanRequestRepository;

const ODS_SCAN_TYPES = ['Inventory_Scan', 'Vulnerability_Scan', 'PolicyCompliance_Scan', 'UDC_Scan', 'SCA_Scan', 'SWCA_scan'];

$send  = in_array('--send', $argv, true);
$asset = null;
$scanType = (string)(Config::get('qualys.ods_scan_type') ?? 'Vulnerability_Scan');
foreach ($argv as $arg) {
    if (preg_match('/^--asset=(.+)$/', $arg, $m)) {
        $asset = trim($m[1]);
    }
    if (preg_match('/^--scan=(.+)$/', $arg, $m)) {
        $scanType = trim($m[1]);
    }
}
if (!in_array($scanType, ODS_SCAN_TYPES, true)) {
    fwrite(STDERR, "Unsupported scan type '{$scanType}' - expected one of: " . implode(', ', ODS_SCAN_TYPES) . "\n");
    exit(2);
}

$pdo = Database::getConnection();
$endpoint = ScanRequestRepository::ODS_ENDPOINT;

// ---------------------------------------------------------------------------
// Part 1: what the API call log already says
// ---------------------------------------------------------------------------
echo "=== On-demand scan endpoint: {$endpoint}\n\n";
echo "--- Part 1: qualys_api_call_log (no API call made)\n";

$summary = $pdo->prepare(
    'SELECT COUNT(*) AS calls,
            SUM(rate_limit_limit IS NOT NULL OR rate_limit_remaining IS NOT NULL) AS with_headers,
            SUM(http_status = 409) AS http_409,
            MIN(called_at) AS first_call, MAX(called_at) AS last_call
     FROM qualys_api_call_log WHERE endpoint = :endpoint'
);
$summary->execute(['endpoint' => $endpoint]);
$s = $summary->fetch();

if ((int)$s['calls'] === 0) {
    echo "No calls to this endpoint have been logged yet.\n";
} else {
    printf("Calls logged          : %d (%s to %s)\n", (int)$s['calls'], $s['first_call'], $s['last_call']);
    printf("With rate-limit header: %d\n", (int)$s['with_headers']);
    printf("HTTP 409 (rate limit) : %d\n", (int)$s['http_409']);

    $limits = $pdo->prepare(
        'SELECT rate_limit_limit, COUNT(*) AS n FROM qualys_api_call_log
         WHERE endpoint = :endpoint AND rate_limit_limit IS NOT NULL
         GROUP BY rate_limit_limit ORDER BY n DESC'
    );
    $limits->execute(['endpoint' => $endpoint]);
    foreach ($limits->fetchAll() as $l) {
        printf("  Qualys reported X-RateLimit-Limit = %d on %d call(s)\n", (int)$l['rate_limit_limit'], (int)$l['n']);
    }

    $busiest = $pdo->prepare(
        'SELECT DATE(called_at) AS day, COUNT(*) AS n FROM qualys_api_call_log
         WHERE endpoint = :endpoint GROUP BY DATE(called_at) ORDER BY n DESC LIMIT 1'
    );
    $busiest->execute(['endpoint' => $endpoint]);
    $b = $busiest->fetch();
    if ($b) {
        printf("Busiest day           : %s with %d call(s)\n", $b['day'], (int)$b['n']);
    }

    echo "\nLast 10 calls:\n";
    $recent = $pdo->prepare(
        'SELECT called_at, http_status, rate_limit_remaining, rate_limit_limit
         FROM qualys_api_call_log WHERE endpoint = :endpoint
         ORDER BY called_at DESC, id DESC LIMIT 10'
    );
    $recent->execute(['endpoint' => $endpoint]);
    printf("  %-19s  %-6s  %-9s  %s\n", 'called_at', 'HTTP', 'remaining', 'limit');
    foreach ($recent->fetchAll() as $r) {
        printf("  %-19s  %-6s  %-9s  %s\n",
            $r['called_at'],
            $r['http_status'] ?? '-',
            $r['rate_limit_remaining'] ?? '-',
            $r['rate_limit_limit'] ?? '-');
    }

    echo "\n";
    if ((int)$s['with_headers'] > 0) {
        echo "=> Qualys HAS sent rate-limit headers on this endpoint - see the limit(s) above.\n";
    } else {
        echo "=> None of the logged calls carried rate-limit headers. That points to no per-call\n"
           . "   limit on this endpoint, but run with --send to see the raw headers for certain.\n";
    }
}

if (!$send) {
    echo "\nNo API call made. To test with one real scan on a single asset:\n"
       . "  php scripts/check_ods_rate_limit.php --send --asset=<hostname or assets.id>\n";
    exit(0);
}

// ---------------------------------------------------------------------------
// Part 2: one real single-asset on-demand scan, every header printed
// ---------------------------------------------------------------------------
echo "\n--- Part 2: one live on-demand scan\n";

if ($asset === null || $asset === '') {
    fwrite(STDERR, "--send needs --asset=<hostname or assets.id>.\n");
    exit(2);
}

if (ctype_digit($asset)) {
    $find = $pdo->prepare('SELECT id, hostname, ip_address, qualys_host_id, qualys_asset_id FROM assets WHERE id = :v');
    $find->execute(['v' => (int)$asset]);
} else {
    $find = $pdo->prepare('SELECT id, hostname, ip_address, qualys_host_id, qualys_asset_id FROM assets WHERE hostname = :v');
    $find->execute(['v' => $asset]);
}
$rows = $find->fetchAll();
if (count($rows) === 0) {
    fwrite(STDERR, "No asset matches '{$asset}'.\n");
    exit(2);
}
if (count($rows) > 1) {
    fwrite(STDERR, "'{$asset}' matches " . count($rows) . " assets - use the assets.id instead:\n");
    foreach ($rows as $r) {
        fwrite(STDERR, sprintf("  id=%d  %s  %s\n", (int)$r['id'], (string)$r['hostname'], (string)$r['ip_address']));
    }
    exit(2);
}
$a = $rows[0];
if ($a['qualys_asset_id'] === null) {
    fwrite(STDERR, "Asset {$a['id']} ({$a['hostname']}) has no AssetView id yet - pick another, or run scripts/resolve_asset_ids.php --confirm first.\n");
    exit(2);
}
$assetViewId = (int)$a['qualys_asset_id'];
printf("Target: %s (assets.id %d, AssetView id %d), scan type %s\n",
    (string)($a['hostname'] ?: $a['ip_address']), (int)$a['id'], $assetViewId, $scanType);

// Share the worker's lock so a test and a real send can never overlap.
$lockPath = sys_get_temp_dir() . '/vulndash_scan_requests.lock';
$lockHandle = \VulnDash\Lib\LockFile::open($lockPath);
if ($lockHandle === false || !flock($lockHandle, LOCK_EX | LOCK_NB)) {
    fwrite(STDERR, "The scan request worker is running (or its lock can't be opened) - try again in a minute.\n");
    exit(1);
}

$tagGuard = Config::get('qualys.agent_scope_tag');
$criteria = '<Criteria field="id" operator="EQUALS">' . $assetViewId . '</Criteria>';
if (is_string($tagGuard) && trim($tagGuard) !== '') {
    $criteria .= '<Criteria field="tagName" operator="EQUALS">' . htmlspecialchars(trim($tagGuard), ENT_XML1) . '</Criteria>';
}
$body = '<?xml version="1.0" encoding="UTF-8"?><ServiceRequest><filters>' . $criteria . '</filters></ServiceRequest>';

$url = rtrim((string)Config::get('qualys.api_base_url'), '/') . $endpoint . '?' . http_build_query([
    'scan'              => $scanType,
    'overrideConfigCpu' => 'false',
]);

$headers = [];
$ch = curl_init($url);
curl_setopt_array($ch, [
    CURLOPT_POST           => true,
    CURLOPT_POSTFIELDS     => $body,
    CURLOPT_HTTPAUTH       => CURLAUTH_BASIC,
    CURLOPT_USERPWD        => Config::get('qualys.username') . ':' . Config::get('qualys.password'),
    CURLOPT_HTTPHEADER     => ['X-Requested-With: Plainsight Security VulnDash', 'Content-Type: text/xml'],
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_CONNECTTIMEOUT => 30,
    CURLOPT_TIMEOUT        => 120,
    CURLOPT_HEADERFUNCTION => function ($h, string $line) use (&$headers): int {
        $t = trim($line);
        if ($t !== '') {
            $headers[] = $t;
        }
        return strlen($line);
    },
]);
$start = microtime(true);
$response = curl_exec($ch);
$httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
$curlError = curl_error($ch);
curl_close($ch);
$duration = round(microtime(true) - $start, 1);

// Pick out anything that looks like a limit, whatever Qualys calls it.
$limitHeaders = [];
$parsed = [];
foreach ($headers as $line) {
    $parts = explode(':', $line, 2);
    if (count($parts) === 2) {
        $name = strtolower(trim($parts[0]));
        $parsed[$name] = trim($parts[1]);
        if (preg_match('/limit|rate|quota|concurren|towait|retry-after/', $name)) {
            $limitHeaders[] = $line;
        }
    }
}

// Log it so the worker's 24h pacing counts this call.
try {
    ApiCallLogRepository::recordCalls([[
        'endpoint'             => $endpoint,
        'api_version'          => 'QPS',
        'called_at'            => date('Y-m-d H:i:s'),
        'http_status'          => $response !== false ? $httpCode : null,
        'duration_sec'         => $duration,
        'response_bytes'       => is_string($response) ? strlen($response) : 0,
        'rate_limit_remaining' => isset($parsed['x-ratelimit-remaining']) ? (int)$parsed['x-ratelimit-remaining'] : null,
        'rate_limit_limit'     => isset($parsed['x-ratelimit-limit']) ? (int)$parsed['x-ratelimit-limit'] : null,
    ]]);
} catch (\Throwable $e) {
    fwrite(STDERR, "(warning: could not record the call in qualys_api_call_log: {$e->getMessage()})\n");
}
flock($lockHandle, LOCK_UN);
fclose($lockHandle);

if ($response === false) {
    fwrite(STDERR, "Request failed: {$curlError}\n");
    exit(1);
}

echo "\nHTTP status: {$httpCode} ({$duration}s)\n";
echo "\nAll response headers:\n";
foreach ($headers as $line) {
    echo "  {$line}\n";
}
echo "\nResponse body:\n" . trim((string)$response) . "\n";

$responseCode = '';
$xml = @simplexml_load_string((string)$response);
if ($xml !== false && isset($xml->responseCode)) {
    $responseCode = (string)$xml->responseCode;
}

echo "\n--- Verdict\n";
if ($limitHeaders !== []) {
    echo "Qualys sent limit-related headers on this endpoint:\n";
    foreach ($limitHeaders as $line) {
        echo "  {$line}\n";
    }
    echo "=> The endpoint IS limited. Set qualys.ods_daily_budget to match (leaving a couple spare).\n";
} elseif ($httpCode === 409) {
    echo "=> HTTP 409 with no limit headers: rate or concurrency limited, numbers not given. Ask Qualys support.\n";
} elseif ($httpCode >= 200 && $httpCode < 300 && $responseCode === 'SUCCESS') {
    echo "=> SUCCESS with no rate-limit headers: no per-call limit is visible on this endpoint.\n"
       . "   The 25-a-day budget looks like an assumption you can relax - confirm with Qualys\n"
       . "   whether the 15,000/day on-demand figure counts scans per asset.\n";
} else {
    echo "=> Inconclusive: HTTP {$httpCode}, responseCode '" . ($responseCode !== '' ? $responseCode : 'none') . "'. See the body above.\n";
}
exit(0);
