<?php
/**
 * The Agent, Software and Accounts tabs of an asset's page - a whole page
 * (header to footer), required by vulnerabilities.php when ?tab= names one
 * of them, before it runs any of the findings-list queries the Overview tab
 * needs. Data: the nightly agent inventory sync
 * (scripts/sync_agent_inventory.php), read through AgentInventoryRepository.
 *
 * Every tab says when the inventory was last refreshed for this host, or
 * that it hasn't been collected yet, so old or missing data is never passed
 * off as current.
 *
 * Expects in scope: $assetDetail, $assetTab ('agent' | 'software' | 'accounts').
 *
 * @var array<string, mixed> $assetDetail
 * @var string $assetTab
 */

use VulnDash\Lib\AgentInventoryRepository;
use VulnDash\Lib\Helpers;

$assetIdInt = (int)$assetDetail['id'];
$inventoryCounts = AgentInventoryRepository::counts($assetIdInt);
$refreshedAt = $assetDetail['inventory_refreshed_at'] ?? null;
$refreshedNote = $refreshedAt !== null
    ? 'Agent inventory last refreshed ' . Helpers::displayDateTime($refreshedAt, 'Y-m-d H:i T') . '.'
    : 'Not collected yet - the nightly agent inventory sync hasn\'t reached this host.';

$softwarePerPage = 100;
if ($assetTab === 'software') {
    $swSearch = isset($_GET['q']) && trim((string)$_GET['q']) !== '' ? trim((string)$_GET['q']) : null;
    $swSort = in_array($_GET['sort'] ?? '', ['name', 'version'], true) ? (string)$_GET['sort'] : 'name';
    $swDir = isset($_GET['dir']) && strtolower((string)$_GET['dir']) === 'desc' ? 'desc' : 'asc';
    $swPage = max(1, (int)($_GET['page'] ?? 1));
    $software = AgentInventoryRepository::software($assetIdInt, $swSearch, $swSort, $swDir, $swPage, $softwarePerPage);
    $swPages = $software['total'] > 0 ? (int)ceil($software['total'] / $softwarePerPage) : 1;
} elseif ($assetTab === 'accounts') {
    $accounts = AgentInventoryRepository::accounts($assetIdInt);
}

$pageTitle = ($assetDetail['hostname'] ?: $assetDetail['ip_address']) . ' - ' . ucfirst($assetTab);
$headingNote = '';
require __DIR__ . '/header.php';
require __DIR__ . '/asset_heading.php';
?>

<p class="panel-note"><?= Helpers::e($refreshedNote) ?></p>

<?php if ($assetTab === 'agent'): ?>
<div class="detail-grid">
    <div class="panel">
        <h2>Qualys Cloud Agent</h2>
        <dl class="kv-list">
            <dt>Agent version</dt><dd class="mono"><?= Helpers::e(($assetDetail['agent_version'] ?? null) ?: '—') ?></dd>
            <dt title="Qualys's agent status, e.g. Active">Status</dt><dd><?= Helpers::e(AgentInventoryRepository::agentStatusLabel($assetDetail['agent_status'] ?? null)) ?></dd>
            <dt title="When the agent last checked in with Qualys">Last check-in</dt><dd class="mono"><?= Helpers::e(Helpers::displayQualysDateTime($assetDetail['agent_last_checked_in'] ?? null)) ?></dd>
            <dt>Last agent report</dt><dd class="mono"><?= Helpers::e(Helpers::displayQualysDateTime($assetDetail['last_scan_date'] ?? null)) ?></dd>
        </dl>
    </div>
    <div class="panel">
        <h2>Machine</h2>
        <?php
        // Qualys lists one processor entry per logical processor, so the
        // count is threads, not physical cores - hence "logical".
        $cpuText = ($assetDetail['cpu_name'] ?? null) ?: '—';
        if (($assetDetail['cpu_name'] ?? null) && (int)($assetDetail['cpu_count'] ?? 0) > 0) {
            $cpuText .= ' (' . (int)$assetDetail['cpu_count'] . ' logical)';
        }
        // Qualys reports MB; shown in GB to one decimal, as an OS would.
        $memoryMb = (int)($assetDetail['total_memory_mb'] ?? 0);
        $memoryText = $memoryMb > 0 ? number_format($memoryMb / 1024, 1) . ' GB' : '—';
        ?>
        <dl class="kv-list">
            <dt title="The last user to log on, as the agent reports it">Last logged-on user</dt><dd class="mono"><?= Helpers::e(($assetDetail['last_logged_on_user'] ?? null) ?: '—') ?></dd>
            <dt>Manufacturer</dt><dd><?= Helpers::e(($assetDetail['manufacturer'] ?? null) ?: '—') ?></dd>
            <dt>Model</dt><dd><?= Helpers::e(($assetDetail['model'] ?? null) ?: '—') ?></dd>
            <dt>Processor</dt><dd><?= Helpers::e($cpuText) ?></dd>
            <dt>Memory</dt><dd><?= Helpers::e($memoryText) ?></dd>
            <dt>BIOS</dt><dd><?= Helpers::e(($assetDetail['bios_description'] ?? null) ?: '—') ?></dd>
            <?php $macAddresses = AgentInventoryRepository::macAddresses($assetIdInt); ?>
            <dt title="Every network interface the agent reports, virtual ones included">MAC addresses</dt>
            <dd><?php if ($macAddresses === []): ?>—<?php else: foreach ($macAddresses as $i => $m): ?><?= $i > 0 ? '<br>' : '' ?><span class="mono"><?= Helpers::e($m['mac']) ?></span><?= $m['interface'] !== '' ? ' <span class="muted">' . Helpers::e($m['interface']) . '</span>' : '' ?><?php endforeach; endif; ?></dd>
        </dl>
    </div>
</div>

<?php elseif ($assetTab === 'software'): ?>
<form method="get" class="filter-bar">
    <input type="hidden" name="asset_id" value="<?= $assetIdInt ?>">
    <input type="hidden" name="tab" value="software">
    <?php if ($swSort !== 'name' || $swDir !== 'asc'): ?>
    <input type="hidden" name="sort" value="<?= Helpers::e($swSort) ?>">
    <input type="hidden" name="dir" value="<?= Helpers::e($swDir) ?>">
    <?php endif; ?>
    <label class="field field-inline">
        <span>Search</span>
        <span class="search-input-wrap">
            <input type="text" name="q" class="search-debounce-input" value="<?= Helpers::e($swSearch ?? '') ?>" placeholder="Name or version…" autocomplete="off">
            <button type="button" class="search-clear" aria-label="Clear search" title="Clear search" <?= $swSearch === null ? 'hidden' : '' ?>>
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
            </button>
        </span>
    </label>

    <noscript><button type="submit" class="btn btn-secondary">Apply</button></noscript>
</form>

<div class="result-count-row">
    <p class="result-count muted"><?= number_format($software['total']) ?> <?= $software['total'] === 1 ? 'package' : 'packages' ?><?= $swSearch !== null ? ' matching "' . Helpers::e($swSearch) . '"' : '' ?></p>
</div>

<div class="table-wrap">
<table class="vuln-table inventory-table">
    <thead>
        <tr>
            <th><?= Helpers::sortLink('Name', 'name', $swSort, $swDir) ?></th>
            <th><?= Helpers::sortLink('Version', 'version', $swSort, $swDir) ?></th>
        </tr>
    </thead>
    <tbody>
        <?php if ($software['rows'] === []): ?>
        <tr class="empty-row"><td colspan="2"><?= $swSearch !== null ? 'No software matches that search.' : 'No software recorded for this host.' ?></td></tr>
        <?php else: foreach ($software['rows'] as $row): ?>
        <tr>
            <td><?= Helpers::e($row['name']) ?></td>
            <td class="mono"><?= Helpers::e($row['version'] !== '' ? $row['version'] : '—') ?></td>
        </tr>
        <?php endforeach; endif; ?>
    </tbody>
</table>
</div>

<?php if ($swPages > 1): ?>
<nav class="pagination" aria-label="Pagination">
    <?php for ($p = 1; $p <= $swPages; $p++):
        $query = $_GET;
        $query['page'] = $p;
    ?>
        <a class="<?= $p === $swPage ? 'active' : '' ?>" href="?<?= htmlspecialchars(http_build_query($query)) ?>"><?= $p ?></a>
    <?php endfor; ?>
</nav>
<?php endif; ?>

<?php else: ?>
<div class="table-wrap">
<table class="vuln-table inventory-table">
    <thead>
        <tr><th>Local account</th></tr>
    </thead>
    <tbody>
        <?php if ($accounts === []): ?>
        <tr class="empty-row"><td>No local accounts recorded for this host.</td></tr>
        <?php else: foreach ($accounts as $username): ?>
        <tr><td class="mono"><?= Helpers::e($username) ?></td></tr>
        <?php endforeach; endif; ?>
    </tbody>
</table>
</div>
<?php endif; ?>

<?php require __DIR__ . '/footer.php'; ?>
