<?php
declare(strict_types=1);

// Possible duplicates (DuplicateAssetFinder, DuplicateDismissalRepository,
// public/duplicates.php): what links two records, what doesn't, tenant
// scoping, and per-account "Not a duplicate".

use VulnDash\Lib\Database;
use VulnDash\Lib\DuplicateAssetFinder;
use VulnDash\Lib\DuplicateDismissalRepository;

/** A finder input row: reporting now unless $lastScan says otherwise. */
function dup_asset(int $id, ?string $hostname, ?string $serial = null, ?string $uuid = null, ?string $lastScan = 'now'): array
{
    return [
        'id' => $id, 'hostname' => $hostname, 'ip_address' => null, 'os' => null,
        'serial_number' => $serial, 'hardware_uuid' => $uuid,
        'last_scan_date' => $lastScan === 'now' ? gmdate('Y-m-d H:i:s') : $lastScan,
        'qualys_first_found' => null, 'last_logged_on_user' => null, 'manufacturer' => null, 'model' => null,
    ];
}

function dup_ids(array $groups): array
{
    return array_map(static fn(array $g): array => $g['asset_ids'], $groups);
}

const OLD_SCAN = '2026-01-01 00:00:00';

test('placeholder serials, UUIDs and hostnames are not evidence', function () {
    foreach (['To Be Filled By O.E.M.', 'Default string', 'System Serial Number', '0', '00000000', '0000-0000-0000-0000-0000-0000-00', 'N/A', '', null, '123'] as $s) {
        eq(DuplicateAssetFinder::normaliseSerial($s), null, 'serial ' . var_export($s, true));
    }
    eq(DuplicateAssetFinder::normaliseSerial(' 5cg1234xyz '), '5CG1234XYZ');
    eq(DuplicateAssetFinder::normaliseSerial('VMware-56 4d 1a 2b'), 'VMWARE-56 4D 1A 2B');

    foreach (['00000000-0000-0000-0000-000000000000', 'FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF', '03000200-0400-0500-0006-000700080009', 'Not Settable', '1234', null] as $u) {
        eq(DuplicateAssetFinder::normaliseUuid($u), null, 'uuid ' . var_export($u, true));
    }
    eq(DuplicateAssetFinder::normaliseUuid('{4c4c4544-0042-3510-8051-b4c04f4a4e32}'), '4C4C4544004235108051B4C04F4A4E32');

    foreach (['localhost', 'MacBook-Pro.local', '10.0.0.5', '', null] as $h) {
        eq(DuplicateAssetFinder::normaliseHostname($h), null, 'hostname ' . var_export($h, true));
    }
    eq(DuplicateAssetFinder::normaliseHostname('DESKTOP-5J7C5UK.corp.local'), 'desktop-5j7c5uk');
});

test('only a physical-looking MAC counts', function () {
    ok(DuplicateAssetFinder::macCounts('00155DAABBCC', 'Microsoft Hyper-V Network Adapter'), 'a Hyper-V guest\'s own card counts');
    ok(DuplicateAssetFinder::macCounts('005056A1B2C3', 'vmxnet3 Ethernet Adapter'), 'a VMware guest\'s own card counts');
    ok(DuplicateAssetFinder::macCounts('3C7C3F112233', 'Intel(R) Ethernet Connection I219-LM'), 'physical card');
    ok(!DuplicateAssetFinder::macCounts('00155DAABBCC', 'vEthernet (Default Switch)'), 'host-side Hyper-V switch');
    ok(!DuplicateAssetFinder::macCounts('0A0027000011', 'VirtualBox Host-Only Ethernet Adapter'), 'VirtualBox host-only');
    ok(!DuplicateAssetFinder::macCounts('3C7C3F112244', 'ZeroTier One [8056c2e21c000001]'), 'ZeroTier by name');
    ok(!DuplicateAssetFinder::macCounts('3C7C3F112255', 'Cisco AnyConnect Secure Mobility Client Virtual Miniport'), 'VPN');
    ok(!DuplicateAssetFinder::macCounts('0242AC110002', 'docker0'), 'locally administered (Docker)');
    ok(!DuplicateAssetFinder::macCounts('DA1B2C3D4E5F', 'Wi-Fi'), 'randomised Wi-Fi MAC');
    ok(!DuplicateAssetFinder::macCounts('000000000000', 'eth0'), 'all zeros');
    ok(!DuplicateAssetFinder::macCounts('01005E000001', 'eth0'), 'multicast');
});

test('a shared hardware UUID or serial is a high-confidence group', function () {
    $groups = DuplicateAssetFinder::findGroups([
        dup_asset(1, 'PC-01', null, '4C4C4544-0042-3510-8051-B4C04F4A4E32', OLD_SCAN),
        dup_asset(2, 'PC-01-NEW', null, '4c4c4544-0042-3510-8051-b4c04f4a4e32'),
        dup_asset(3, 'LAPTOP-7', '5CG1234XYZ'),
        dup_asset(4, 'LAPTOP-7B', '5cg1234xyz '),
        dup_asset(5, 'LONER', 'ABCD9999'),
    ], []);
    eq(dup_ids($groups), [[3, 4], [1, 2]], 'two groups, lone record left out, sorted by hostname within confidence');
    eq(array_column($groups, 'confidence'), ['high', 'high']);
    eq($groups[1]['reasons'][0]['label'], 'Same hardware UUID');
    eq($groups[1]['members'][0]['id'], 2, 'the reporting record first');
    ok($groups[1]['any_stale'] && $groups[1]['members'][1]['stale'] !== null, 'old record flagged not reporting');
    ok(!$groups[0]['any_stale'], 'both reporting');
});

test('hostname alone: medium if a record stopped reporting, low if both still report', function () {
    $groups = DuplicateAssetFinder::findGroups([
        dup_asset(1, 'reception.corp.local', null, null, OLD_SCAN),
        dup_asset(2, 'RECEPTION'),
        dup_asset(3, 'accounts-pc'),
        dup_asset(4, 'ACCOUNTS-PC.other.local'),
    ], []);
    eq(dup_ids($groups), [[1, 2], [3, 4]]);
    eq(array_column($groups, 'confidence'), ['medium', 'low']);
    eq($groups[0]['reasons'], [['type' => 'hostname', 'label' => 'Same hostname', 'value' => 'reception']]);
});

test('MACs link records, and a MAC with a matching name is high confidence', function () {
    $mac = static fn(string $m, string $if = 'Ethernet') => ['mac' => $m, 'interface' => $if];
    $groups = DuplicateAssetFinder::findGroups([
        dup_asset(1, 'WS-1'), dup_asset(2, 'WS-1'),
        dup_asset(3, 'WS-2'), dup_asset(4, 'WS-2-REBUILT'),
        dup_asset(5, 'HOSTA'), dup_asset(6, 'HOSTB'),
    ], [
        1 => [$mac('3C7C3F000001')], 2 => [$mac('3C7C3F000001')],
        3 => [$mac('3C7C3F000002')], 4 => [$mac('3C7C3F000002')],
        5 => [$mac('00155D000009', 'vEthernet (WSL)')], 6 => [$mac('00155D000009', 'vEthernet (WSL)')],
    ]);
    eq(dup_ids($groups), [[1, 2], [3, 4]], 'shared virtual-switch MAC links nothing');
    eq(array_column($groups, 'confidence'), ['high', 'medium']);
    eq($groups[1]['reasons'][0]['value'], '3C:7C:3F:00:00:02', 'shown formatted');
});

test('links are transitive, and a value on too many records is ignored', function () {
    $assets = [dup_asset(1, 'alpha', null, null, OLD_SCAN), dup_asset(2, 'ALPHA', 'SER-12345'), dup_asset(3, 'beta', 'ser-12345')];
    for ($i = 10; $i < 10 + DuplicateAssetFinder::MAX_SHARED + 1; $i++) {
        $assets[] = dup_asset($i, "box-$i", 'CHEAP-BOARD-1');
    }
    $groups = DuplicateAssetFinder::findGroups($assets, []);
    eq(dup_ids($groups), [[1, 2, 3]], 'alpha-ALPHA by name, ALPHA-beta by serial; the over-shared serial links nothing');
    eq(array_column($groups[0]['reasons'], 'type'), ['serial', 'hostname']);
});

test('a dismissed group stays hidden until a new record joins it', function () {
    eq(DuplicateAssetFinder::pairs([3, 1, 2]), [[1, 2], [1, 3], [2, 3]]);
    ok(DuplicateAssetFinder::isDismissed([1, 2], ['1-2' => true]), 'dismissed');
    ok(!DuplicateAssetFinder::isDismissed([1, 2, 3], ['1-2' => true]), 'third record brings it back');
});

/** Gives host-a (ClientA), host-b (ClientB) and a second ClientA asset the same serial. */
function seed_duplicate_estate(): void
{
    seed_estate();
    $pdo = Database::getConnection();
    $pdo->exec("INSERT INTO assets (id, qualys_host_id, hostname, ip_address, last_scan_date) VALUES (4, 1004, 'host-a-old', '10.0.0.4', '" . OLD_SCAN . "')");
    $pdo->exec('INSERT INTO asset_tags (asset_id, tag_id) VALUES (4, 1)');
    $pdo->exec("UPDATE assets SET serial_number = 'SHARED-SN-1' WHERE id IN (1, 2, 4)");
}

test('a client only ever sees groups among its own assets', function () {
    seed_duplicate_estate();
    $admin = DuplicateDismissalRepository::groupsFor(1, [], true, null);
    eq(dup_ids($admin['open']), [[1, 2, 4]], 'admin sees all three');

    $client = DuplicateDismissalRepository::groupsFor(2, [1], false, null);
    eq(dup_ids($client['open']), [[1, 4]], 'client sees only its two - host-b is not in the set at all');

    $other = DuplicateDismissalRepository::groupsFor(2, [], false, null);
    eq($other['open'], [], 'no tags, nothing');

    $near = DuplicateDismissalRepository::groupsFor(2, [1], false, null, ['id' => 4, 'hostname' => 'host-a-old', 'serial_number' => 'SHARED-SN-1', 'hardware_uuid' => null]);
    eq(dup_ids($near['open']), [[1, 4]], 'the asset-page read finds the same group');
});

test('Not a duplicate is per account, scope-checked, and can be restored', function () {
    seed_duplicate_estate();
    // The client posts host-b's id too: it isn't theirs, so it's dropped.
    eq(DuplicateDismissalRepository::setDismissed(2, [1, 4, 2], [1], false), 2);
    eq((int)Database::getConnection()->query('SELECT COUNT(*) FROM asset_duplicate_dismissals')->fetchColumn(), 1, 'one pair, 1-4');

    $client = DuplicateDismissalRepository::groupsFor(2, [1], false, null);
    eq([$client['open'], dup_ids($client['dismissed'])], [[], [[1, 4]]]);
    eq(dup_ids(DuplicateDismissalRepository::groupsFor(1, [], true, null)['open']), [[1, 2, 4]], "the admin's view is unchanged");

    eq(DuplicateDismissalRepository::setDismissed(2, [1], [1], false), 0, 'one asset is not a group');
    DuplicateDismissalRepository::setDismissed(2, [1, 4], [1], false, true);
    eq(dup_ids(DuplicateDismissalRepository::groupsFor(2, [1], false, null)['open']), [[1, 4]], 'restored');
});

test('pages: duplicates list, asset badge, assets link, dismiss form - no cross-tenant leak', function () {
    seed_duplicate_estate();
    $pdo = Database::getConnection();
    $pdo->exec("INSERT INTO asset_mac_addresses (asset_id, mac, interface_name) VALUES (1, '3C7C3F000001', 'Ethernet'), (4, '3C7C3F000001', 'Ethernet')");

    $page = render_page('duplicates.php', '', 'client');
    ok(!str_contains($page, 'PHPERR'), $page);
    ok(str_contains($page, 'host-a-old') && str_contains($page, 'High confidence') && str_contains($page, 'Same MAC address'), 'group shown');
    ok(!str_contains($page, 'host-b'), 'other tenant never shown');
    ok(str_contains($page, 'contact Plainsight Security'), 'client without uninstall rights is told who to ask');

    $admin = render_page('duplicates.php', '', 'admin');
    ok(str_contains($admin, 'host-b') && str_contains($admin, 'uninstall its agent from the Assets page'), 'admin sees the cross-tag group');

    $assets = render_page('assets.php', '', 'client');
    ok(str_contains($assets, '1 possible duplicate'), 'link on the assets page');

    $detail = render_page('vulnerabilities.php', 'asset_id=4', 'client');
    ok(!str_contains($detail, 'PHPERR') && str_contains($detail, 'Possible duplicate · 1 other record'), 'badge on the asset page');
    $agentTab = render_page('vulnerabilities.php', 'asset_id=1&tab=agent', 'client');
    ok(str_contains($agentTab, '3C:7C:3F:00:00:01') && str_contains($agentTab, 'Possible duplicate'), 'MAC on the Agent tab, badge on every tab');

    $focus = render_page('duplicates.php', 'asset_id=4', 'client');
    ok(str_contains($focus, 'is in.') && str_contains($focus, 'host-a-old'), 'focused on one group');
    ok(!str_contains(render_page('duplicates.php', 'asset_id=2', 'client'), 'host-b'), 'cannot focus another tenant\'s asset');

    render_page('duplicates.php', '', 'client', 'action=dismiss&asset_ids[]=1&asset_ids[]=4');
    eq((int)$pdo->query('SELECT COUNT(*) FROM asset_duplicate_dismissals WHERE user_id = 2')->fetchColumn(), 1, 'dismissed via the form');
    eq(audit_rows(1)[0][0], 'asset.duplicate_dismissed');
    ok(str_contains(render_page('duplicates.php', '', 'client'), 'No possible duplicates found.'), 'gone from the client\'s list');
    ok(!str_contains(render_page('vulnerabilities.php', 'asset_id=4', 'client'), 'Possible duplicate ·'), 'and the badge');
    ok(str_contains(render_page('duplicates.php', 'dismissed=1', 'client'), '>Restore</button>'), 'shown with Restore when asked');
    ok(str_contains(render_page('duplicates.php', '', 'admin'), 'host-a-old'), 'still open for the admin');
});
