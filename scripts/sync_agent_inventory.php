#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Nightly agent inventory sync (2026-11-29): each agent host's agent version,
 * status and last check-in, local account usernames, installed software
 * (name and version) and MAC addresses (2026-12-03, for the Possible
 * duplicates page), from Qualys's Host Asset search - shown on the Agent,
 * Software and Accounts tabs of an asset's page. Tables and design:
 * database/migrations/2026-11-29-add-agent-inventory.sql.
 *
 * API cost: one QPS call per qualys.inventory_page_size hosts (default 100),
 * so 1 call at 90 hosts and 100 at 10,000. QPS isn't covered by the
 * licence's 25-calls-per-endpoint-per-day limit (a one-off probe made 30
 * calls in a row on 2026-11-29 and none were refused), and none of the VM budgets the host
 * syncs need are touched. The search asks for just the stored fields
 * (QualysApiClient::INVENTORY_FIELDS) - about a third of a full record, the
 * rest being open ports and a copy of the detections this app already has.
 *
 * Every host, every night - not only hosts Qualys marks as changed: the
 * "changed since" date filters matched about half the estate in a day and
 * can't be shown to move on every software change, so filtering would save
 * at most half the calls and risk missing changes.
 *
 * Also puts back the case of each host's name and DNS name as the agent
 * reports it ("ZorinOS"), which the VM APIs the host syncs read lowercase
 * (2026-11-30) - case only; see AgentInventoryWriter.
 *
 * Only hosts this app already stores (assets.qualys_host_id) are written; a
 * host Qualys has that the host syncs haven't picked up yet is counted and
 * skipped. A host Qualys doesn't return keeps its previous inventory, with
 * its old inventory_refreshed_at showing how old it is.
 *
 * Each host is written in its own transaction (AgentInventoryWriter), so a
 * failure partway through keeps everything written so far; the run is then
 * marked failed in sync_log, which the status panel and sync-health alerts
 * show like any other job's.
 *
 * Usage:
 *   php scripts/sync_agent_inventory.php              # normal run (cron, nightly)
 *   php scripts/sync_agent_inventory.php --dry-run    # fetch and summarise, write nothing
 *
 * Cron (www-data, see README "Cron jobs"):
 *   4 1 * * *  .../scripts/cron-run agent-inventory-sync php .../scripts/sync_agent_inventory.php >> /var/log/vulndash/agent_inventory.log 2>&1
 */

require_once __DIR__ . '/../src/bootstrap.php';
require_once __DIR__ . '/lib/QualysApiClient.php';

use VulnDash\Lib\AgentInventoryWriter;
use VulnDash\Lib\ApiCallLogRepository;
use VulnDash\Lib\Config;
use VulnDash\Lib\Database;
use VulnDash\Lib\LockFile;
use VulnDash\Scripts\QualysApiClient;

$options = getopt('', ['dry-run', 'help']);
if (isset($options['help'])) {
    fwrite(STDOUT, "Usage: php scripts/sync_agent_inventory.php [--dry-run]\n");
    exit(0);
}
$dryRun = isset($options['dry-run']);

$lockPath = sys_get_temp_dir() . '/vulndash_agent_inventory_sync.lock';
$lockHandle = LockFile::open($lockPath);
if ($lockHandle === false) {
    fwrite(STDERR, "Could not open lock file {$lockPath} - check its ownership/permissions (this is a real error, not a normal overlapping-run skip).\n");
    exit(1);
}
@chmod($lockPath, 0666);
if (!flock($lockHandle, LOCK_EX | LOCK_NB)) {
    fwrite(STDOUT, "Another agent inventory sync is already running - exiting.\n");
    exit(0);
}

$pdo = Database::getConnection();
$client = new QualysApiClient(
    (string)Config::get('qualys.api_base_url'),
    (string)Config::get('qualys.username'),
    (string)Config::get('qualys.password'),
    (string)(Config::get('qualys.api_version') ?? '4.0')
);
$scopeTag = Config::get('qualys.agent_scope_tag') !== null ? (string)Config::get('qualys.agent_scope_tag') : '';
$pageSize = (int)(Config::get('qualys.inventory_page_size') ?? 100);

$logId = null;
if (!$dryRun) {
    $pdo->prepare('INSERT INTO sync_log (sync_type, started_at, status) VALUES (:type, :started, :status)')
        ->execute(['type' => 'agent_inventory', 'started' => date('Y-m-d H:i:s'), 'status' => 'running']);
    $logId = (int)$pdo->lastInsertId();
}

// Set rather than exit()ing inside the catch: exit() skips the finally below,
// which would leak the lock and drop the API call log.
$exitCode = 0;

try {
    fwrite(STDOUT, date('Y-m-d H:i:s') . ' Agent inventory sync starting' . ($dryRun ? ' (dry run - nothing will be written)' : '')
        . ($scopeTag !== '' ? ", hosts tagged \"{$scopeTag}\"" : '') . ", {$pageSize} per call.\n");

    $writer = new AgentInventoryWriter($pdo);
    $seen = $written = $unknown = $softwareRows = $macCount = $hostsWithMacs = 0;
    foreach ($client->fetchAgentInventory($scopeTag, $pageSize) as $host) {
        $seen++;
        // Counted in a dry run too, so --dry-run shows whether Qualys is
        // returning MAC addresses at all before anything relies on them.
        if (!empty($host['mac_addresses'])) {
            $hostsWithMacs++;
            $macCount += count($host['mac_addresses']);
        }
        if ($dryRun) {
            $softwareRows += count($host['software'] ?? []);
            continue;
        }
        $rows = $writer->write($host);
        if ($rows === null) {
            $unknown++;
            continue;
        }
        $written++;
        $softwareRows += $rows;
    }

    $pruned = $dryRun ? 0 : $writer->pruneOrphanTitles();

    fwrite(STDOUT, "Qualys returned {$seen} host(s) in " . count($client->getCallLog()) . " call(s); "
        . "{$macCount} MAC address(es) on {$hostsWithMacs} host(s); "
        . ($dryRun
            ? "{$softwareRows} software entries in total. Dry run - nothing written.\n"
            : "stored {$written}, skipped {$unknown} not (yet) stored by the host syncs; {$softwareRows} software rows written, {$pruned} unused software title(s) removed.\n"));

    if ($logId !== null) {
        $pdo->prepare('UPDATE sync_log SET status = :status, completed_at = :completed, records_processed = :count WHERE id = :id')
            ->execute(['status' => 'success', 'completed' => date('Y-m-d H:i:s'), 'count' => $written, 'id' => $logId]);
    }
} catch (\Throwable $e) {
    if ($logId !== null) {
        $pdo->prepare('UPDATE sync_log SET status = :status, completed_at = :completed, error_message = :err WHERE id = :id')
            ->execute(['status' => 'failed', 'completed' => date('Y-m-d H:i:s'), 'err' => $e->getMessage(), 'id' => $logId]);
    }
    fwrite(STDERR, 'Agent inventory sync failed: ' . $e->getMessage() . "\n");
    $exitCode = 1;
} finally {
    try {
        ApiCallLogRepository::recordCalls($client->getCallLog());
    } catch (\Throwable $logError) {
        fwrite(STDERR, 'Warning: failed to persist API call log: ' . $logError->getMessage() . "\n");
    }
    flock($lockHandle, LOCK_UN);
    fclose($lockHandle);
}

exit($exitCode);
