<?php
declare(strict_types=1);

// Dashboard CE+ assessment countdown (2026-12-05): tags in view with an
// assessment date today or later, soonest three first, with hosts failing
// today and hosts that would fail on the day - the same figures as the CE+
// Readiness page's per-tag table (CePlusReadiness::summariseTag()).

use VulnDash\Lib\CePlusReadiness;
use VulnDash\Lib\Database;

function set_assessment(int $tagId, ?string $modify): void
{
    $date = $modify === null ? null : (new \DateTimeImmutable('now', new \DateTimeZone('Europe/London')))->modify($modify)->format('Y-m-d');
    Database::getConnection()->prepare('UPDATE tags SET ce_assessment_date = :d WHERE id = :id')->execute(['d' => $date, 'id' => $tagId]);
}

test('a failing host shows on the countdown, only for the tags in view', function () {
    seed_estate();   // host-a's critical has no patch date, so it fails today
    set_assessment(1, '+10 days');
    set_assessment(2, '+5 days');

    $client = render_page('dashboard.php', '', 'client');
    ok(!str_contains($client, 'PHPERR'), 'no PHP errors: ' . substr($client, 0, 300));
    ok(str_contains($client, '<strong>ClientA</strong>: CE+ assessment in 10 days.'), 'ClientA countdown');
    ok(str_contains($client, '<strong class="mono">1</strong> of 1 host would fail today'), 'failing today');
    ok(!str_contains($client, 'ClientB'), "another tenant's date isn't shown");

    $admin = render_page('dashboard.php', '', 'admin');
    ok(strpos($admin, '<strong>ClientB</strong>: CE+') < strpos($admin, '<strong>ClientA</strong>: CE+'), 'soonest first');
});

test('at risk today but failing by the date; passing; past dates hidden', function () {
    seed_estate();
    $pdo = Database::getConnection();
    // Patch released 10 days ago: inside the 14-day window, due in 4 days.
    $pdo->exec('UPDATE knowledge_base SET patch_published_date = UTC_TIMESTAMP() - INTERVAL 10 DAY WHERE qid IN (5001, 5002)');

    set_assessment(1, '+10 days');
    $page = render_page('dashboard.php', '', 'client');
    ok(str_contains($page, 'would pass today, but <strong class="mono">1</strong> would fail on the day'), 'projected fail');

    set_assessment(1, '+1 day');
    $page = render_page('dashboard.php', '', 'client');
    ok(str_contains($page, 'CE+ assessment tomorrow.') && str_contains($page, 'on track to pass'), 'deadline after the date');

    set_assessment(1, '-1 day');
    ok(!str_contains(render_page('dashboard.php', '', 'client'), 'ce-countdown'), 'past date: no countdown');
    set_assessment(1, null);
    ok(!str_contains(render_page('dashboard.php', '', 'client'), 'ce-countdown'), 'no date: no countdown');
});

test('at most three, the rest linked', function () {
    seed_estate();
    $pdo = Database::getConnection();
    $pdo->exec("INSERT INTO tags (id, qualys_tag_id, name) VALUES (3,'103','ClientC'),(4,'104','ClientD')");
    $pdo->exec('INSERT INTO asset_tags (asset_id, tag_id) VALUES (1,3),(1,4)');
    set_assessment(1, '+1 day');
    set_assessment(2, '+2 days');
    set_assessment(3, '+3 days');
    set_assessment(4, '+4 days');
    $page = render_page('dashboard.php', '', 'admin');
    ok(!str_contains($page, 'PHPERR'), 'no PHP errors');
    eq(substr_count($page, 'class="ce-countdown-item'), 3);
    ok(!str_contains($page, '<strong>ClientD</strong>: CE+') && str_contains($page, '+1 more upcoming assessment on CE+ Readiness'), 'fourth linked');

    // Narrowed to one tag, only that one.
    $one = render_page('dashboard.php', 'view_tag=4', 'admin');
    eq(substr_count($one, 'class="ce-countdown-item'), 1);
    ok(str_contains($one, '<strong>ClientD</strong>: CE+'), 'selected tag');
});

test('summariseTag counts only hosts in scope', function () {
    $hosts = [1 => ['status' => CePlusReadiness::FAIL], 2 => ['status' => CePlusReadiness::PASS]];
    $s = CePlusReadiness::summariseTag($hosts, [1, 2, 3, 2], null, '2026-12-05');
    eq([$s['hosts'], $s['fail'], $s['pass'], $s['upcoming'], $s['projected_fail']], [2, 1, 1, false, null]);
});
