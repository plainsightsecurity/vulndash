<?php
declare(strict_types=1);

// "Mark as patched" and "Verify fixes" (2026-12-05) - PatchClaimRepository.
// Marks are shared by everyone who can see the host, limited to findings the
// caller can see, and resolve on read to awaiting / still detected. "Verify
// fixes" queues one on-demand scan per host with marks awaiting verification,
// never one per finding.

use VulnDash\Lib\Database;
use VulnDash\Lib\PatchClaimRepository;
use VulnDash\Lib\VulnerabilityRepository;

/** Detection ids in the standard estate: 1 = host-a critical, 2 = host-a medium, 3 = host-b high, 4 = untagged. */
/**
 * The standard estate with every detection last found a day ago, in UTC like
 * the real column (seed_estate() uses local NOW(), an hour ahead in summer,
 * which would read as "found again after the mark").
 */
function seed_patch_estate(): void
{
    seed_estate();
    Database::getConnection()->exec('UPDATE host_detections SET last_found = UTC_TIMESTAMP() - INTERVAL 1 DAY');
}

function scan_requests(): array
{
    return Database::getConnection()->query('SELECT asset_id FROM scan_request_queue ORDER BY asset_id')->fetchAll(\PDO::FETCH_COLUMN);
}

test('a client marks its own findings only; the mark is shared', function () {
    seed_patch_estate();
    $r = PatchClaimRepository::mark([1, 2, 3, 4, 999], 2, [1], false);
    eq([$r['marked'], $r['not_permitted'], $r['hostnames']], [2, 3, ['host-a']]);

    $states = PatchClaimRepository::statesFor([1, 2, 3]);
    eq(array_keys($states), [1, 2]);
    eq([$states[1]['state'], $states[1]['marked_by']], [PatchClaimRepository::AWAITING, 'client']);

    // The admin sees the client's mark: shared, not personal.
    $admin = VulnerabilityRepository::getPatchClaimSummary([], true, null);
    eq([$admin['awaiting'], $admin['still_detected'], $admin['awaiting_asset_ids']], [2, 0, [1]]);
    // Another client tag sees none of it.
    eq(VulnerabilityRepository::getPatchClaimSummary([2], false, null)['awaiting'], 0);
});

test('a scan after the mark that still finds it means still detected; marking again resets', function () {
    seed_patch_estate();
    $pdo = Database::getConnection();
    PatchClaimRepository::mark([1], 2, [1], false);
    $pdo->exec('UPDATE patch_claims SET marked_at = UTC_TIMESTAMP() - INTERVAL 2 HOUR');
    $pdo->exec('UPDATE host_detections SET last_found = UTC_TIMESTAMP() - INTERVAL 3 HOUR WHERE id = 1');
    eq(PatchClaimRepository::statesFor([1])[1]['state'], PatchClaimRepository::AWAITING, 'last seen before the mark');

    $pdo->exec('UPDATE host_detections SET last_found = UTC_TIMESTAMP() - INTERVAL 1 HOUR WHERE id = 1');
    eq(PatchClaimRepository::statesFor([1])[1]['state'], PatchClaimRepository::STILL_DETECTED, 'seen again after');
    $s = VulnerabilityRepository::getPatchClaimSummary([1], false, null);
    eq([$s['awaiting'], $s['still_detected'], $s['awaiting_asset_ids']], [0, 1, []], 'nothing left to verify');
    eq(VulnerabilityRepository::getDetectionsCount([1], false, ['patch_state' => PatchClaimRepository::STILL_DETECTED]), 1, 'list filter agrees');
    eq(VulnerabilityRepository::getDetectionsCount([1], false, ['patch_state' => PatchClaimRepository::AWAITING]), 0);

    PatchClaimRepository::mark([1], 2, [1], false);
    eq(PatchClaimRepository::statesFor([1])[1]['state'], PatchClaimRepository::AWAITING, 'marked again');
});

test('the mark goes when the sync removes the fixed detection, and can be cleared', function () {
    seed_patch_estate();
    PatchClaimRepository::mark([1, 2], 2, [1], false);
    Database::getConnection()->exec('DELETE FROM host_detections WHERE id = 1');
    eq(array_keys(PatchClaimRepository::statesFor([1, 2])), [2], 'fixed one cascades away');

    eq(PatchClaimRepository::clear([2, 3], [1], false), ['cleared' => 1, 'not_permitted' => 1]);
    eq(PatchClaimRepository::statesFor([2]), []);
});

test('marks do not change any count', function () {
    seed_patch_estate();
    $before = VulnerabilityRepository::getSeverityCounts([1], false, null, false, 2);
    PatchClaimRepository::mark([1, 2], 2, [1], false);
    eq(VulnerabilityRepository::getSeverityCounts([1], false, null, false, 2), $before);
});

test('list page: mark, then Verify fixes queues one scan per host', function () {
    seed_patch_estate();
    $pdo = Database::getConnection();
    $pdo->exec("INSERT INTO host_detections (asset_id, qid, status, first_found, last_found, effective_cvss_score, effective_cvss_source, is_ce_plus_fail)
                VALUES (1,5002,'Active',NOW(),UTC_TIMESTAMP() - INTERVAL 1 DAY,7.5,'CVSS3',1)");   // a third finding on host-a (id 5)

    $out = render_page('vulnerabilities.php', 'asset_id=1', 'client', 'action=mark_patched&detection_ids[]=1&detection_ids[]=2&detection_ids[]=5&detection_ids[]=3');
    ok(!str_contains($out, 'PHPERR'), 'no PHP errors: ' . substr($out, 0, 300));
    eq(array_keys(PatchClaimRepository::statesFor([1, 2, 3, 5])), [1, 2, 5], "host-b's finding refused");
    eq(audit_rows(1)[0][0], 'finding.marked_patched');

    $page = render_page('vulnerabilities.php', 'asset_id=1', 'client');
    ok(!str_contains($page, 'PHPERR'), 'no PHP errors');
    ok(str_contains($page, 'Patched · awaiting verification'), 'row badge');
    ok(str_contains($page, 'marked as patched</a>') && str_contains($page, 'value="verify_fixes"'), 'bar with Verify fixes');

    render_page('vulnerabilities.php', 'asset_id=1', 'client', 'action=verify_fixes');
    eq(scan_requests(), [1], 'three marks, one scan');

    // Again straight away: already waiting, nothing new queued.
    render_page('vulnerabilities.php', 'asset_id=1', 'client', 'action=verify_fixes');
    eq(scan_requests(), [1]);

    $page = render_page('vulnerabilities.php', 'asset_id=1', 'client');
    ok(str_contains($page, 'A scan of this host was requested at'), 'request shown on the host page');
});

test('list page across hosts verifies each host with marks, in scope', function () {
    seed_patch_estate();
    PatchClaimRepository::mark([1], 1, [], true);   // host-a (ClientA)
    PatchClaimRepository::mark([3], 1, [], true);   // host-b (ClientB)
    PatchClaimRepository::mark([4], 1, [], true);   // untagged

    // A ClientA client only reaches host-a.
    render_page('vulnerabilities.php', '', 'client', 'action=verify_fixes');
    eq(scan_requests(), [1]);

    // The admin, narrowed to ClientB, only reaches host-b.
    render_page('vulnerabilities.php', 'view_tag=2', 'admin', 'action=verify_fixes');
    eq(scan_requests(), [1, 2]);

    $page = render_page('vulnerabilities.php', 'patched=awaiting', 'admin');
    ok(!str_contains($page, 'PHPERR'), 'no PHP errors');
    ok(str_contains($page, 'Patched, awaiting verification') && str_contains($page, 'Verify fixes on'), 'filter chip and bar');
});

test('clear from the list, and an empty selection is refused', function () {
    seed_patch_estate();
    PatchClaimRepository::mark([1], 2, [1], false);
    render_page('vulnerabilities.php', '', 'client', 'action=clear_patched&detection_ids[]=1');
    eq(PatchClaimRepository::statesFor([1]), []);
    $out = render_page('vulnerabilities.php', '', 'client', 'action=mark_patched');
    ok(!str_contains($out, 'PHPERR'), 'no PHP errors');
    eq((int)Database::getConnection()->query('SELECT COUNT(*) FROM patch_claims')->fetchColumn(), 0);
});

test('detail page marks and clears; another tenant cannot', function () {
    seed_patch_estate();
    render_page('vulnerability_detail.php', '', 'client', 'detection_id=1&action=mark_patched');
    eq(array_keys(PatchClaimRepository::statesFor([1])), [1]);
    $page = render_page('vulnerability_detail.php', 'id=1', 'client');
    ok(!str_contains($page, 'PHPERR'), 'no PHP errors: ' . substr($page, 0, 300));
    ok(str_contains($page, 'Patched · awaiting verification') && str_contains($page, 'Clear patched mark'), 'badge and clear button');

    render_page('vulnerability_detail.php', '', 'client', 'detection_id=3&action=mark_patched');
    eq(PatchClaimRepository::statesFor([3]), [], "host-b's finding untouched");

    render_page('vulnerability_detail.php', '', 'client', 'detection_id=1&action=clear_patched');
    eq(PatchClaimRepository::statesFor([1]), []);
});
