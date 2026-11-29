#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * One-off test: does Qualys's 25-calls-per-24h-per-endpoint licence limit
 * also apply to the QPS (Asset Management) API? Added 2026-11-29 to decide
 * whether a daily agent-inventory sync (software, agent info, accounts from
 * /qps/rest/2.0/search/am/hostasset) can scale to 10,000 hosts - it needs
 * ~100 QPS calls a day at that size, so a 25/day cap would rule it out.
 *
 * Why a test is needed: the VM endpoints report their limit in rate-limit
 * headers (25 per 86400s on this subscription), but QPS calls come back with
 * none, Qualys's limits document says its limits don't apply to Asset
 * Management, and this app's call log has never gone over 25 QPS calls in a
 * day (busiest: 22) - so neither the docs nor the history settle it.
 *
 * What it does with --confirm: calls POST /qps/rest/2.0/count/am/hostasset
 * (counting the agent-scope-tag hosts, so the answer doubles as the estate
 * size) up to --max times, one second apart, and stops at the FIRST
 * refusal - an HTTP 409/429, any other non-200, or a responseCode other than
 * SUCCESS. That endpoint was chosen because nothing else in the app calls
 * it: if Qualys counts QPS per endpoint, as it does the VM API, the worst
 * case is using up an endpoint nothing needs. Each response is a few bytes.
 *
 * THE RISK: if Qualys instead counts all QPS endpoints together, reaching a
 * cap here also blocks the QPS calls the app does make - asset id lookups,
 * agent setup, tag searches, and client on-demand scan requests - for up to
 * 24 hours. Run it late in the evening.
 *
 * Reading the result:
 *   - every call succeeds, past 25 in the last 24h: no 25/day cap on QPS.
 *   - refused at or near 25: the cap applies, and the inventory sync can't
 *     scale - see the "QPS calls in the last 24h" figure it prints, which
 *     includes the app's own calls (a rolling window counts them too).
 *
 * Without --confirm it only reports the last 24h of QPS calls and the plan.
 * Every call is recorded in the API call log like any other.
 *
 * Usage:
 *   php scripts/probe_qps_rate_limit.php                # dry run
 *   php scripts/probe_qps_rate_limit.php --confirm      # up to 30 calls
 *   php scripts/probe_qps_rate_limit.php --confirm --max=35
 */

require_once __DIR__ . '/../src/bootstrap.php';
require_once __DIR__ . '/lib/QualysApiClient.php';

use VulnDash\Lib\ApiCallLogRepository;
use VulnDash\Lib\Config;
use VulnDash\Lib\Database;
use VulnDash\Scripts\QualysApiClient;

const PROBE_ENDPOINT = '/qps/rest/2.0/count/am/hostasset';
const LICENCE_LIMIT  = 25;
const MAX_CAP        = 40;

$options = getopt('', ['confirm', 'max:', 'help']);
if (isset($options['help'])) {
    fwrite(STDOUT, "Usage: php scripts/probe_qps_rate_limit.php [--confirm] [--max=<calls, default 30, at most " . MAX_CAP . ">]\n");
    exit(0);
}
$confirm = isset($options['confirm']);
$max = isset($options['max']) ? (int)$options['max'] : 30;
if ($max <= LICENCE_LIMIT || $max > MAX_CAP) {
    fwrite(STDERR, '--max must be more than ' . LICENCE_LIMIT . ' (or the test proves nothing) and at most ' . MAX_CAP . ".\n");
    exit(1);
}

$pdo = Database::getConnection();

/** QPS calls in the rolling 24h window, in total and on the probe endpoint. */
$last24h = static function () use ($pdo): array {
    $row = $pdo->query(
        "SELECT COUNT(*) AS total, COALESCE(SUM(endpoint = '" . PROBE_ENDPOINT . "'), 0) AS probe
           FROM qualys_api_call_log
          WHERE api_version = 'QPS' AND called_at > NOW() - INTERVAL 24 HOUR"
    )->fetch(\PDO::FETCH_ASSOC);
    return ['total' => (int)$row['total'], 'probe' => (int)$row['probe']];
};

$before = $last24h();
fwrite(STDOUT, "QPS calls in the last 24h before this run: {$before['total']} in total, {$before['probe']} on " . PROBE_ENDPOINT . ".\n");

$scopeTag = Config::get('qualys.agent_scope_tag') !== null ? (string)Config::get('qualys.agent_scope_tag') : null;
$criteria = $scopeTag !== null && $scopeTag !== '' ? [['tagName', 'EQUALS', $scopeTag]] : [];

if (!$confirm) {
    fwrite(STDOUT, "Dry run. With --confirm this makes up to {$max} calls to " . PROBE_ENDPOINT
        . ($scopeTag !== null ? " (counting hosts tagged \"{$scopeTag}\")" : '')
        . ", one second apart, stopping at the first refusal.\n"
        . "If Qualys counts all QPS endpoints together, a refusal also blocks the app's own QPS calls (asset id lookups, agent setup, tag searches, on-demand scans) for up to 24 hours - run it late in the evening.\n");
    exit(0);
}

$client = new QualysApiClient(
    (string)Config::get('qualys.api_base_url'),
    (string)Config::get('qualys.username'),
    (string)Config::get('qualys.password'),
    (string)(Config::get('qualys.api_version') ?? '4.0')
);
// A 409 asking for any wait at all is the answer we're looking for - fail
// on it straight away rather than sleeping and retrying.
$client->setMaxRateLimitWaitSec(0);

// Set rather than exit()ing inside the catch: exit() skips the finally below,
// which would silently drop the API call log.
$exitCode = 0;
$succeeded = 0;
$refusal = null;

try {
    for ($i = 1; $i <= $max; $i++) {
        try {
            $raw = $client->countHostAssetsRaw($criteria);
        } catch (\RuntimeException $e) {
            $refusal = "call {$i}: " . $e->getMessage();
            break;
        }

        $log = $client->getCallLog();
        $status = $log !== [] ? end($log)['http_status'] : null;
        $rate = $client->getLastRateLimitInfo();

        $prevLibxml = libxml_use_internal_errors(true);
        $xml = simplexml_load_string($raw);
        libxml_clear_errors();
        libxml_use_internal_errors($prevLibxml);
        $code = $xml !== false ? trim((string)($xml->responseCode ?? '')) : '';
        $count = $xml !== false ? trim((string)($xml->count ?? '')) : '';

        $headers = ($rate !== null && $rate['limit'] !== null)
            ? "  rate-limit headers: {$rate['remaining']}/{$rate['limit']}" . ($rate['window_sec'] !== null ? " per {$rate['window_sec']}s" : '')
            : '  no rate-limit headers';
        fwrite(STDOUT, sprintf("  call %2d: HTTP %s, %s%s%s\n", $i, $status ?? '?', $code !== '' ? $code : '(no responseCode)', $count !== '' ? ", count {$count}" : '', $headers));

        if ($status !== 200 || $code !== 'SUCCESS') {
            $detail = $xml !== false ? trim((string)($xml->responseErrorDetails->errorMessage ?? '')) : '';
            $refusal = "call {$i}: HTTP " . ($status ?? '?') . ($code !== '' ? ", {$code}" : '') . ($detail !== '' ? " - {$detail}" : '')
                . ($xml === false ? ' - body: ' . mb_substr(trim((string)preg_replace('/\s+/', ' ', strip_tags($raw))), 0, 160) : '');
            break;
        }
        $succeeded++;
        if ($i < $max) {
            sleep(1);
        }
    }
} finally {
    try {
        ApiCallLogRepository::recordCalls($client->getCallLog());
    } catch (\Throwable $logError) {
        fwrite(STDERR, 'Warning: failed to persist API call log: ' . $logError->getMessage() . "\n");
    }
}

$after = $last24h();
fwrite(STDOUT, "\n{$succeeded} call(s) succeeded. QPS calls in the last 24h now: {$after['total']} in total, {$after['probe']} on " . PROBE_ENDPOINT . ".\n");

if ($refusal === null) {
    fwrite(STDOUT, "RESULT: no refusal - {$after['probe']} calls to this endpoint and {$after['total']} QPS calls in total within 24h, past the " . LICENCE_LIMIT . "/day licence limit. That limit does not apply to QPS.\n");
} else {
    fwrite(STDOUT, "Stopped at the first refusal - {$refusal}\n");
    if ($after['probe'] <= LICENCE_LIMIT + 1 || $after['total'] <= LICENCE_LIMIT + 1) {
        fwrite(STDOUT, "RESULT: refused at about the " . LICENCE_LIMIT . "-call mark - the licence limit looks to apply to QPS too.\n");
    } else {
        fwrite(STDOUT, "RESULT: refused, but not at the " . LICENCE_LIMIT . "-call mark - something else (e.g. a concurrency limit or an error). Check the reason above before drawing a conclusion.\n");
    }
    $exitCode = 1;
}

exit($exitCode);
