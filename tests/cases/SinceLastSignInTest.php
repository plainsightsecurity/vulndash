<?php
declare(strict_types=1);

// Dashboard "since you last signed in" banner (2026-12-05): the previous
// sign-in is captured at sign-in and kept for the session, and
// VulnerabilityRepository::getChangesSince() counts new findings (by when they
// reached the dashboard), fixes, new assets and assets that stopped reporting
// since then - all within the caller's tag scope.

use VulnDash\Lib\Auth;
use VulnDash\Lib\Database;
use VulnDash\Lib\StaleAgent;
use VulnDash\Lib\VulnerabilityRepository;

/** Puts every seeded detection and asset well before $since, so only what a test adds counts. */
function age_estate(): void
{
    $pdo = Database::getConnection();
    $pdo->exec('UPDATE host_detections SET created_at = NOW() - INTERVAL 10 DAY');
    $pdo->exec('UPDATE assets SET created_at = NOW() - INTERVAL 10 DAY');
}

test('sign-in keeps the previous sign-in for the session; first sign-in has none', function () {
    seed_estate();
    eq(Auth::attemptLogin('client', 'pw-123456789'), Auth::RESULT_SUCCESS);
    eq($_SESSION['previous_login_at'], null, 'first ever sign-in');

    Database::getConnection()->exec("UPDATE users SET last_login_at = '2026-11-30 08:15:00' WHERE id = 2");
    $_SESSION = [];
    eq(Auth::attemptLogin('client', 'pw-123456789'), Auth::RESULT_SUCCESS);
    eq($_SESSION['previous_login_at'], '2026-11-30 08:15:00', 'the sign-in before this one');
    ok((string)Database::getConnection()->query('SELECT last_login_at FROM users WHERE id = 2')->fetchColumn() !== '2026-11-30 08:15:00', 'last_login_at moved on');
});

test("view as uses the client's last sign-in and gives the admin's back", function () {
    seed_estate();
    Database::getConnection()->exec("UPDATE users SET last_login_at = '2026-12-01 09:00:00' WHERE id = 2");
    $_SESSION = ['user_id' => 1, 'username' => 'admin', 'is_admin' => true, 'tag_ids' => [], 'session_epoch' => 0,
                 'previous_login_at' => '2026-12-04 17:00:00'];
    Auth::startImpersonation(2);
    eq($_SESSION['previous_login_at'], '2026-12-01 09:00:00');
    Auth::stopImpersonation();
    eq($_SESSION['previous_login_at'], '2026-12-04 17:00:00');
});

test('counts new, fixed, new assets and stopped reporting, scoped', function () {
    seed_estate();
    age_estate();
    $pdo = Database::getConnection();
    $since = date('Y-m-d H:i:s', time() - 3600);

    // New since: one critical on host-a (ClientA), one high on host-b (ClientB).
    $pdo->exec("INSERT INTO knowledge_base (qid, title, severity_level, cvss3_base, patchable) VALUES (5005,'Another critical',5,9.1,1),(5006,'Another high',4,7.2,1)");
    $pdo->exec("INSERT INTO host_detections (asset_id, qid, status, first_found, last_found, effective_cvss_score, effective_cvss_source, is_ce_plus_fail, created_at)
                VALUES (1,5005,'New',NOW() - INTERVAL 40 DAY,NOW(),9.1,'CVSS3',1,NOW()),(2,5006,'New',NOW(),NOW(),7.2,'CVSS3',1,NOW())");
    // Fixed since on host-a; an older fix that doesn't count.
    $pdo->exec("INSERT INTO detection_resolutions (asset_id, qid, effective_cvss_score, resolved_at) VALUES (1,5002,7.5,NOW()),(1,5004,2.6,NOW() - INTERVAL 2 DAY)");
    // A new asset tagged ClientA; host-a stopped reporting since; host-b was already stale before.
    $pdo->exec("INSERT INTO assets (id, qualys_host_id, hostname, ip_address, last_scan_date, created_at) VALUES (4,1004,'host-new','10.0.0.4',UTC_TIMESTAMP(),NOW())");
    $pdo->exec('INSERT INTO asset_tags (asset_id, tag_id) VALUES (4,1)');
    $days = StaleAgent::staleAfterDays();
    $pdo->exec("UPDATE assets SET last_scan_date = UTC_TIMESTAMP() - INTERVAL $days DAY - INTERVAL 30 MINUTE WHERE id = 1");
    $pdo->exec("UPDATE assets SET last_scan_date = UTC_TIMESTAMP() - INTERVAL 30 DAY WHERE id = 2");

    $client = VulnerabilityRepository::getChangesSince([1], false, null, $since, false, 2);
    eq($client, ['new' => 1, 'new_critical' => 1, 'new_high' => 0, 'fixed' => 1, 'new_assets' => 1, 'stopped_reporting' => 1], 'client sees ClientA only');

    $admin = VulnerabilityRepository::getChangesSince([], true, null, $since, false, 1);
    eq([$admin['new'], $admin['new_critical'], $admin['new_high'], $admin['stopped_reporting']], [2, 1, 1, 1], 'admin sees both; host-b was stale before');

    eq(VulnerabilityRepository::getChangesSince([], true, 2, $since, false, 1)['new'], 1, 'admin narrowed to ClientB');
    eq(VulnerabilityRepository::getChangesSince([], false, null, $since)['new'], 0, 'client with no tags sees nothing');
});

test('hidden findings are left out unless revealed, and the list link matches', function () {
    seed_estate();
    age_estate();
    $pdo = Database::getConnection();
    $since = date('Y-m-d H:i:s', time() - 3600);
    $pdo->exec('UPDATE host_detections SET created_at = NOW() WHERE asset_id = 1');
    $pdo->exec('INSERT INTO hidden_issues (user_id, qid, asset_id) VALUES (2, 5003, 1)');

    eq(VulnerabilityRepository::getChangesSince([1], false, null, $since, false, 2)['new'], 1, 'hidden one left out');
    eq(VulnerabilityRepository::getChangesSince([1], false, null, $since, true, 2)['new'], 2, 'revealed');
    eq(VulnerabilityRepository::getDetectionsCount([1], false, ['seen_since' => $since], null, false, 2), 1, 'seen_since list equals the banner');
});

test('the dashboard shows the banner, and the list link opens', function () {
    seed_estate();
    age_estate();
    Database::getConnection()->exec('UPDATE host_detections SET created_at = NOW() WHERE id = 1');
    $since = date('Y-m-d H:i:s', time() - 3600);
    putenv('VD_PREVIOUS_LOGIN=' . $since);
    try {
        $page = render_page('dashboard.php', '', 'client');
        $list = render_page('vulnerabilities.php', 'seen_since=' . rawurlencode($since), 'client');
    } finally {
        putenv('VD_PREVIOUS_LOGIN');
    }
    ok(!str_contains($page, 'PHPERR'), 'no PHP errors: ' . substr($page, 0, 300));
    ok(str_contains($page, 'Since you last signed in'), 'banner shown');
    ok(str_contains($page, '<strong>1</strong> new finding</a> (1 critical)'), 'new finding counted');
    ok(str_contains($page, 'seen_since=' . rawurlencode($since)) || str_contains($page, 'seen_since=' . urlencode($since)), 'links to the list');
    ok(str_contains($list, 'New since ') && str_contains($list, '1 result<'), 'list filtered to it: ' . (preg_match('/\d+ results?</', $list, $m) ? $m[0] : '?'));

    $none = render_page('dashboard.php', '', 'client');
    ok(!str_contains($none, 'Since you last signed in'), 'no banner without a previous sign-in');
});

test('nothing changed says so; a bad seen_since is ignored', function () {
    seed_estate();
    age_estate();
    putenv('VD_PREVIOUS_LOGIN=' . date('Y-m-d H:i:s', time() - 60));
    try {
        $page = render_page('dashboard.php', '', 'client');
    } finally {
        putenv('VD_PREVIOUS_LOGIN');
    }
    ok(str_contains($page, 'nothing has changed'), 'quiet banner');
    $list = render_page('vulnerabilities.php', 'seen_since=yesterday', 'client');
    ok(!str_contains($list, 'PHPERR') && !str_contains($list, 'New since'), 'ignored');
});
