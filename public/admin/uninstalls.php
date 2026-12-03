<?php
declare(strict_types=1);

require_once __DIR__ . '/../../src/bootstrap.php';

use VulnDash\Lib\AgentUninstallRepository;
use VulnDash\Lib\AuditLog;
use VulnDash\Lib\Auth;
use VulnDash\Lib\Helpers;

/*
 * Agent uninstall queue (2026-12-03): every uninstall request from the
 * Assets page and the Possible duplicates page, newest first, and a Cancel
 * button on any still pending.
 *
 * Cancel deletes the pending row (AgentUninstallRepository::cancelPending()),
 * which ends the suppression, so the asset is back on the dashboard at once.
 * Only 'pending' rows can be cancelled: once the worker
 * (scripts/process_agent_uninstalls.php) has claimed one ('processing') the
 * call to Qualys may already be on its way, and the DELETE's own
 * status = 'pending' condition makes that race safe - a row claimed between
 * page load and click simply isn't cancelled, and the page says so.
 * Admins only.
 */

Auth::requireAdmin();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'cancel') {
    if (!Helpers::verifyCsrf($_POST['csrf_token'] ?? null)) {
        Helpers::setFlash('Your session expired - please try that again.', 'error');
        header('Location: /admin/uninstalls');
        exit;
    }
    $id = (int)($_POST['id'] ?? 0);
    $row = AgentUninstallRepository::find($id);
    $name = $row !== null ? (string)($row['hostname'] ?: $row['ip_address'] ?: 'host ' . $row['qualys_host_id']) : '';
    if ($row !== null && AgentUninstallRepository::cancelPending($id)) {
        AuditLog::record('agent.uninstall_cancelled', [
            'target_type'  => 'assets',
            'target_id'    => $row['asset_id'] !== null ? (int)$row['asset_id'] : null,
            'target_label' => $name,
            'details'      => ['requested_by' => $row['requested_by_username'], 'requested_at' => $row['requested_at']],
        ]);
        Helpers::setFlash('Uninstall cancelled for ' . $name . '. It is back on the dashboard and its agent will not be uninstalled.');
    } else {
        Helpers::setFlash('Too late to cancel' . ($name !== '' ? ' ' . $name : '') . ' - the uninstall job has already picked it up. Its status is shown below.', 'error');
    }
    header('Location: /admin/uninstalls');
    exit;
}

$rows = AgentUninstallRepository::listAll(200);
$pendingCount = count(array_filter($rows, static fn(array $r): bool => $r['status'] === 'pending'));

$statusBadge = [
    'pending'     => ['badge-warn', 'Pending'],
    'processing'  => ['badge-accent', 'In progress'],
    'uninstalled' => ['badge-active', 'Uninstalled'],
    'failed'      => ['badge-danger', 'Failed'],
];

$flash     = Helpers::getFlash();
$csrfToken = Helpers::csrfToken();

$pageTitle = 'Agent Uninstalls';
require __DIR__ . '/../../src/views/header.php';
?>

<div class="page-heading">
    <h1>Agent Uninstalls</h1>
    <p class="page-subtitle">Uninstall requests from the Assets and Possible duplicates pages, newest first. The uninstall job runs every 20 minutes; until it picks a request up, the request can be cancelled and the asset comes straight back to the dashboard.</p>
</div>

<?php if ($flash): ?>
<div class="flash flash-<?= Helpers::e($flash['type']) ?>"><?= Helpers::e($flash['message']) ?></div>
<?php endif; ?>

<?php if ($rows === []): ?>
<div class="panel"><p class="chart-empty">No uninstall requests yet.</p></div>
<?php else: ?>
<p class="result-count"><?= number_format($pendingCount) ?> pending<?= count($rows) >= 200 ? ' &middot; showing the latest 200 requests' : '' ?></p>
<div class="table-wrap">
<table class="vuln-table">
    <thead>
        <tr>
            <th>Hostname</th>
            <th>IP address</th>
            <th>Status</th>
            <th>Requested by</th>
            <th>Requested</th>
            <th>Completed</th>
            <th class="col-num">Attempts</th>
            <th>Note</th>
            <th aria-label="Actions"></th>
        </tr>
    </thead>
    <tbody>
        <?php foreach ($rows as $r):
            [$badgeClass, $badgeLabel] = $statusBadge[$r['status']] ?? ['badge-neutral', (string)$r['status']];
            $name = (string)($r['hostname'] ?: $r['ip_address'] ?: 'host ' . $r['qualys_host_id']);
        ?>
        <tr>
            <td class="nowrap"><?= Helpers::e($name) ?></td>
            <td class="mono"><?= Helpers::e((string)($r['ip_address'] ?: '—')) ?></td>
            <td><span class="badge <?= $badgeClass ?>"><?= Helpers::e($badgeLabel) ?></span></td>
            <td><?= Helpers::e((string)($r['requested_by_username'] ?? '—')) ?></td>
            <td class="mono"><?= Helpers::e(Helpers::displayDateTime($r['requested_at'], 'd/m/Y H:i')) ?></td>
            <td class="mono"><?= Helpers::e(Helpers::displayDateTime($r['processed_at'], 'd/m/Y H:i')) ?></td>
            <td class="col-num mono"><?= (int)$r['attempts'] ?></td>
            <td class="audit-details"><?= Helpers::e((string)($r['last_error'] ?? '')) ?></td>
            <td class="nowrap">
                <?php if ($r['status'] === 'pending'): ?>
                <form method="post" action="/admin/uninstalls" onsubmit="return confirm(<?= Helpers::jsAttr('Cancel the uninstall for ' . $name . '?' . "\n\n" . 'Its agent will not be uninstalled, and the asset comes back to the dashboard straight away.') ?>);">
                    <input type="hidden" name="csrf_token" value="<?= Helpers::e($csrfToken) ?>">
                    <input type="hidden" name="id" value="<?= (int)$r['id'] ?>">
                    <button type="submit" name="action" value="cancel" class="btn btn-sm btn-secondary">Cancel</button>
                </form>
                <?php endif; ?>
            </td>
        </tr>
        <?php endforeach; ?>
    </tbody>
</table>
</div>
<?php endif; ?>

<?php require __DIR__ . '/../../src/views/footer.php'; ?>
