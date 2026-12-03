<?php
/**
 * Heading and tab bar for an asset's page (vulnerabilities.php?asset_id=),
 * shared by the Overview tab (the findings list, rendered by
 * vulnerabilities.php itself) and the inventory tabs
 * (src/views/asset_inventory_tabs.php), so the two can't drift apart.
 *
 * Tabs are links carrying only asset_id and tab: switching tab deliberately
 * drops the findings list's filters, sort and page, which mean nothing on
 * the other tabs. Overview is the default, so the page looks exactly as it
 * always did until a tab is chosen (decision 2026-11-29).
 *
 * Expects in scope: $assetDetail (VulnerabilityRepository::getAssetDetail()),
 * $assetTab (current tab key), $inventoryCounts
 * (AgentInventoryRepository::counts()), $headingNote (subtitle suffix, or ''),
 * and the page's $tagIds / $isAdmin, for the "Possible duplicate" badge.
 *
 * The badge (2026-12-03) shows when this asset is in a possible duplicate
 * group the account hasn't marked "Not a duplicate", and links to that group
 * on public/duplicates.php. Only records sharing a name, serial, UUID or MAC
 * with this one are read (DuplicateDismissalRepository::groupsFor()'s $near).
 *
 * @var array<string, mixed> $assetDetail
 * @var string $assetTab
 * @var array{software: int, accounts: int} $inventoryCounts
 * @var string $headingNote
 */

use VulnDash\Lib\Auth;
use VulnDash\Lib\DuplicateDismissalRepository;
use VulnDash\Lib\Helpers;

$dupGroups = DuplicateDismissalRepository::groupsFor(Auth::userId(), $tagIds, $isAdmin, null, $assetDetail)['open'];
$dupOthers = $dupGroups !== [] ? count($dupGroups[0]['asset_ids']) - 1 : 0;

$assetTabs = [
    'overview' => 'Overview',
    'agent'    => 'Agent',
    'software' => 'Software',
    'accounts' => 'Accounts',
];
?>
<div class="page-heading detail-heading-row">
    <div>
        <h1><?= Helpers::e($assetDetail['hostname'] ?: $assetDetail['ip_address'] ?: 'Unknown host') ?></h1>
        <p class="page-subtitle">
            <?= Helpers::e($assetDetail['ip_address'] ?: '—') ?><?php if (!empty($assetDetail['os'])): ?> · <?= Helpers::e($assetDetail['os']) ?><?php endif; ?><?= $headingNote !== '' ? ' · ' . Helpers::e($headingNote) : '' ?>
            <?php if ($dupOthers > 0): ?>
            <a class="badge badge-warn badge-dup" href="/duplicates?asset_id=<?= (int)$assetDetail['id'] ?>" title="Shares a hardware UUID, serial number, MAC address or hostname with <?= $dupOthers ?> other record<?= $dupOthers === 1 ? '' : 's' ?> - see Possible duplicates">Possible duplicate · <?= $dupOthers ?> other record<?= $dupOthers === 1 ? '' : 's' ?></a>
            <?php endif; ?>
        </p>
    </div>
    <a class="btn btn-secondary" href="/assets">&larr; Back to assets</a>
</div>
<nav class="tab-nav" aria-label="Asset sections">
    <?php foreach ($assetTabs as $key => $label):
        $query = ['asset_id' => (int)$assetDetail['id']] + ($key === 'overview' ? [] : ['tab' => $key]);
        $count = $inventoryCounts[$key] ?? null;
    ?>
    <a href="?<?= Helpers::e(http_build_query($query)) ?>" class="<?= $assetTab === $key ? 'active' : '' ?>"<?= $assetTab === $key ? ' aria-current="page"' : '' ?>><?= Helpers::e($label) ?><?php if ($count !== null): ?> <span class="tab-count"><?= number_format($count) ?></span><?php endif; ?></a>
    <?php endforeach; ?>
</nav>
