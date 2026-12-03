<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/bootstrap.php';

use VulnDash\Lib\AuditLog;
use VulnDash\Lib\Auth;
use VulnDash\Lib\DuplicateDismissalRepository;
use VulnDash\Lib\Helpers;
use VulnDash\Lib\StaleAgent;
use VulnDash\Lib\UserRepository;
use VulnDash\Lib\VulnerabilityRepository;

/*
 * Possible duplicates (2026-12-03): asset records that look like the same
 * machine - usually an agent reinstall or a rebuild, which Qualys treats as
 * a new asset. Matching rules: DuplicateAssetFinder.
 *
 * Report only, by decision: nothing here uninstalls an agent or changes any
 * count. Accounts that can uninstall agents do that from the Assets page as
 * usual. Every account, client or admin, sees only its own assets (the
 * finder is only ever given those) and can mark a group "Not a duplicate",
 * which changes only its own view - like hiding a finding.
 *
 * ?asset_id= narrows the page to the group one asset is in (the link from
 * an asset's page), without touching the Tags selection.
 */

Auth::check();

$tagIds  = Auth::tagIds();
$isAdmin = Auth::isAdmin();
$userId  = Auth::userId();

$availableTags   = $isAdmin ? UserRepository::listTags() : UserRepository::getTagsByIds($tagIds);
$availableTagIds = array_map('intval', array_column($availableTags, 'id'));
$viewTagId = Helpers::resolveViewTag($availableTagIds);

$showDismissed = !empty($_GET['dismissed']);
$focusAsset = isset($_GET['asset_id']) && $_GET['asset_id'] !== ''
    ? VulnerabilityRepository::getAssetDetail((int)$_GET['asset_id'], $tagIds, $isAdmin)
    : null;

$keepQuery = array_filter([
    'dismissed' => $showDismissed ? '1' : null,
    'asset_id'  => $focusAsset !== null ? (string)(int)$focusAsset['id'] : null,
], static fn ($v) => $v !== null);
$selfUrl = '/duplicates' . ($keepQuery ? '?' . http_build_query($keepQuery) : '');

if ($_SERVER['REQUEST_METHOD'] === 'POST' && in_array($_POST['action'] ?? '', ['dismiss', 'restore'], true)) {
    if (!Helpers::verifyCsrf($_POST['csrf_token'] ?? null)) {
        Helpers::setFlash('Your session expired - please try that again.', 'error');
        header('Location: ' . $selfUrl);
        exit;
    }
    $restore = $_POST['action'] === 'restore';
    $assetIds = array_map('intval', (array)($_POST['asset_ids'] ?? []));
    // Scope-checked inside: anything this account can't see is dropped.
    $done = DuplicateDismissalRepository::setDismissed($userId, $assetIds, $tagIds, $isAdmin, $restore);
    if ($done > 0) {
        $names = array_map(
            static fn(array $r): string => (string)($r['hostname'] ?: $r['ip_address'] ?: '#' . $r['id']),
            VulnerabilityRepository::getScopedAssetsByIds($assetIds, $tagIds, $isAdmin)
        );
        AuditLog::record($restore ? 'asset.duplicate_restored' : 'asset.duplicate_dismissed', [
            'target_type'  => 'assets',
            'target_label' => implode(', ', array_slice($names, 0, 10)) . (count($names) > 10 ? ', ...' : ''),
            'details'      => ['hosts' => $names],
        ]);
        Helpers::setFlash($restore
            ? 'Restored - this group shows as a possible duplicate again.'
            : 'Marked as not duplicates. This only changes your own view; the group comes back if another matching record appears.');
    } else {
        Helpers::setFlash('Nothing to change - those assets are no longer available.', 'error');
    }
    header('Location: ' . $selfUrl);
    exit;
}

$groups = DuplicateDismissalRepository::groupsFor($userId, $tagIds, $isAdmin, $focusAsset !== null ? null : $viewTagId, $focusAsset);
$listed = $showDismissed ? array_merge($groups['open'], $groups['dismissed']) : $groups['open'];
$dismissedKeys = array_flip(array_column($groups['dismissed'], 'key'));

$flash     = Helpers::getFlash();
$csrfToken = Helpers::csrfToken();

$confidenceBadge = [
    'high'   => ['badge-danger', 'High confidence'],
    'medium' => ['badge-warn', 'Medium confidence'],
    'low'    => ['badge-neutral', 'Low confidence'],
];

$pageTitle = 'Possible duplicates';
require __DIR__ . '/../src/views/header.php';
?>

<div class="page-heading page-heading-actions">
    <div>
        <h1>Possible duplicates</h1>
        <p class="page-subtitle">Asset records that look like the same machine.</p>
    </div>
    <a class="btn btn-secondary" href="/assets">&larr; Back to assets</a>
</div>

<p class="panel-note">
    When an agent is reinstalled or a machine is rebuilt, Qualys treats it as a new asset, so the old record
    stays on the dashboard with its last findings until it's removed. Records are grouped when they share a
    hardware UUID, serial number, MAC address or hostname. Nothing on this page changes your assets:
    <?= Auth::canUninstall()
        ? 'to remove an old record, uninstall its agent from the Assets page.'
        : 'if an old record needs removing, contact Plainsight Security.' ?>
</p>

<?php if ($flash): ?>
<div class="flash flash-<?= Helpers::e($flash['type']) ?>"><?= Helpers::e($flash['message']) ?></div>
<?php endif; ?>

<?php if ($focusAsset !== null): ?>
<p class="result-count">
    Showing the group <strong><?= Helpers::e($focusAsset['hostname'] ?: $focusAsset['ip_address'] ?: 'this asset') ?></strong> is in.
    <a href="/duplicates">Show all possible duplicates</a>
</p>
<?php else: ?>
<form method="get" class="filter-bar">
    <?php if (!empty($availableTags)): ?>
    <label class="field field-inline">
        <span>Tags</span>
        <select name="view_tag" onchange="this.form.submit();">
            <option value="">All<?= $isAdmin ? ' tags' : ' your tags' ?></option>
            <?php foreach ($availableTags as $tag): ?>
            <option value="<?= (int)$tag['id'] ?>" <?= $viewTagId === (int)$tag['id'] ? 'selected' : '' ?>><?= Helpers::e($tag['name']) ?></option>
            <?php endforeach; ?>
        </select>
    </label>
    <?php render_view_tag_access_until($availableTags, $viewTagId); ?>
    <?php endif; ?>
    <label class="checkbox-field">
        <input type="checkbox" name="dismissed" value="1" <?= $showDismissed ? 'checked' : '' ?> onchange="this.form.submit()">
        <span>Show groups marked not duplicates <span class="checkbox-hint">(<?= count($groups['dismissed']) ?>)</span></span>
    </label>
    <noscript><button type="submit" class="btn btn-secondary">Apply</button></noscript>
</form>

<p class="result-count"><?= number_format(count($groups['open'])) ?> possible duplicate group<?= count($groups['open']) === 1 ? '' : 's' ?></p>
<?php endif; ?>

<?php if ($listed === []): ?>
<div class="panel"><p class="muted"><?= $focusAsset !== null
    ? 'This asset doesn\'t look like a duplicate of anything you can see' . ($groups['dismissed'] !== [] && !$showDismissed ? ' (or you\'ve marked its group as not duplicates)' : '') . '.'
    : 'No possible duplicates found.' ?></p></div>
<?php endif; ?>

<?php foreach ($listed as $group):
    $isDismissed = isset($dismissedKeys[$group['key']]);
    [$confClass, $confLabel] = $confidenceBadge[$group['confidence']];
?>
<section class="panel dup-group" id="<?= Helpers::e($group['key']) ?>">
    <div class="dup-group-head">
        <div>
            <span class="badge <?= $confClass ?>"><?= $confLabel ?></span>
            <?php if ($isDismissed): ?><span class="badge badge-neutral">Marked not duplicates</span><?php endif; ?>
            <ul class="dup-reasons">
                <?php foreach ($group['reasons'] as $reason): ?>
                <li><?= Helpers::e($reason['label']) ?> <span class="mono"><?= Helpers::e($reason['value']) ?></span></li>
                <?php endforeach; ?>
            </ul>
            <p class="muted dup-explain"><?= $group['any_stale']
                ? 'At least one of these records has stopped reporting - most likely the agent was reinstalled or the machine rebuilt, and the record that stopped is the old one.'
                : 'All of these records are still reporting - this could be a cloned machine or disk image, or different machines with the same name.' ?></p>
        </div>
        <form method="post" action="<?= Helpers::e($selfUrl) ?>">
            <input type="hidden" name="csrf_token" value="<?= Helpers::e($csrfToken) ?>">
            <?php foreach ($group['asset_ids'] as $id): ?>
            <input type="hidden" name="asset_ids[]" value="<?= (int)$id ?>">
            <?php endforeach; ?>
            <?php if ($isDismissed): ?>
            <button type="submit" name="action" value="restore" class="btn btn-sm btn-secondary">Restore</button>
            <?php else: ?>
            <button type="submit" name="action" value="dismiss" class="btn btn-sm btn-secondary" title="Hide this group from your own view of this page">Not a duplicate</button>
            <?php endif; ?>
        </form>
    </div>
    <div class="table-wrap">
    <table class="vuln-table">
        <thead>
            <tr>
                <th>Hostname</th>
                <th>Status</th>
                <th>IP address</th>
                <th>OS</th>
                <th>Serial number</th>
                <th>Last logged-on user</th>
                <th title="When Qualys first saw this record">First found</th>
                <th>Last report</th>
            </tr>
        </thead>
        <tbody>
            <?php foreach ($group['members'] as $i => $m): ?>
            <tr>
                <td class="nowrap"><a href="/vulnerabilities?asset_id=<?= (int)$m['id'] ?>"><?= Helpers::e($m['hostname'] ?: $m['ip_address'] ?: 'Unknown host') ?></a></td>
                <td>
                    <?php if ($m['stale'] !== null): ?>
                    <span class="badge sev-medium badge-stale"><?= Helpers::e(StaleAgent::label($m['stale'])) ?></span>
                    <?php else: ?>
                    <span class="badge badge-active">Reporting</span>
                    <?php endif; ?>
                    <?php if ($i === 0 && $group['any_stale'] && $m['stale'] === null): ?>
                    <span class="badge badge-accent" title="The record that reported most recently">Most recent</span>
                    <?php endif; ?>
                </td>
                <td class="mono"><?= Helpers::e($m['ip_address'] ?: '—') ?></td>
                <td><?= Helpers::e($m['os'] ?: '—') ?></td>
                <td class="mono"><?= Helpers::e($m['serial_number'] ?: '—') ?></td>
                <td class="mono"><?= Helpers::e($m['last_logged_on_user'] ?: '—') ?></td>
                <td class="mono"><?= Helpers::e(Helpers::displayQualysDateTime($m['qualys_first_found'])) ?></td>
                <td class="mono"><?= Helpers::e(Helpers::displayQualysDateTime($m['last_scan_date'])) ?></td>
            </tr>
            <?php endforeach; ?>
        </tbody>
    </table>
    </div>
</section>
<?php endforeach; ?>

<?php require __DIR__ . '/../src/views/footer.php'; ?>
