<?php
declare(strict_types=1);

// The Performance part of API Usage > Server: page timings, sync durations
// and the memory/load reading - the signs the server needs a bigger plan.

use VulnDash\Lib\Database;
use VulnDash\Lib\PageTiming;
use VulnDash\Lib\ServerHealth;

test('page timings aggregate per page per day', function () {
    PageTiming::record('/vulnerabilities.php', 300);
    PageTiming::record('/vulnerabilities.php', 2500);
    PageTiming::record('/dashboard.php', 100);
    PageTiming::record('/admin/users.php', 50, date('Y-m-d', strtotime('-20 days'))); // outside 7 days
    $rows = PageTiming::slowest(7);
    eq(array_column($rows, 'page'), ['/vulnerabilities', '/dashboard'], 'slowest first, old day excluded');
    eq([$rows[0]['requests'], $rows[0]['avg_ms'], $rows[0]['max_ms'], $rows[0]['slow']], [2, 1400, 2500, 1]);
});

test('page name is the script, never the query string', function () {
    eq(PageTiming::pageName('/admin/users.php'), '/admin/users');
    eq(PageTiming::pageName('/index.php'), '/');
});

test('a timing write failure never throws', function () {
    Database::getConnection()->exec('RENAME TABLE page_timing TO page_timing_x');
    try {
        PageTiming::record('/dashboard.php', 10);
        ok(true, 'no exception');
    } finally {
        Database::getConnection()->exec('RENAME TABLE page_timing_x TO page_timing');
    }
});

test('sync durations: median, longest, last, and the week before', function () {
    $pdo = Database::getConnection();
    $now = time();
    $ins = $pdo->prepare("INSERT INTO sync_log (sync_type, started_at, completed_at, status) VALUES (?, ?, ?, ?)");
    $run = function (string $type, int $hoursAgo, int $secs, string $status = 'success') use ($ins, $now) {
        $start = $now - $hoursAgo * 3600;
        $ins->execute([$type, date('Y-m-d H:i:s', $start), date('Y-m-d H:i:s', $start + $secs), $status]);
    };
    foreach ([[48, 20], [24, 30], [2, 40], [1, 300]] as [$h, $s]) { $run('host_detections', $h, $s); }
    $run('host_detections', 3, 9999, 'failed');             // failures don't count
    foreach ([[200, 10], [190, 14]] as [$h, $s]) { $run('host_detections', $h, $s); } // week before
    $run('knowledge_base', 12, 95);
    $d = ServerHealth::syncDurations(7, $now);
    eq(array_column($d, 'type'), ['host_detections', 'knowledge_base']);
    eq([$d[0]['runs'], $d[0]['typical'], $d[0]['longest'], $d[0]['last'], $d[0]['typical_before']], [4, 35, 300, 300, 12]);
    eq([$d[1]['typical'], $d[1]['typical_before']], [95, null]);
});

test('memory and load parsing', function () {
    $meminfo = "MemTotal:        2000000 kB\nMemFree:          100000 kB\nMemAvailable:    1200000 kB\nSwapTotal:       2621436 kB\nSwapFree:        2542588 kB\n";
    $r = ServerHealth::memoryAndLoad($meminfo, "0.50 1.20 2.40 1/234 5678\n", 2);
    eq([$r['mem_available'], $r['swap_used'], $r['load'], $r['cpus'], $r['load_per_cpu']],
        [1200000.0 * 1024, (2621436.0 - 2542588.0) * 1024, [0.5, 1.2, 2.4], 2, 1.2]);
    eq(ServerHealth::duration(45), '45s');
    eq(ServerHealth::duration(200), '3m 20s');
    eq(ServerHealth::duration(3900), '1h 05m');
});

test('API Usage page shows the Performance section', function () {
    seed_estate(); // the admin account the page signs in as
    PageTiming::record('/vulnerabilities.php', 420);
    $out = render_page('admin/api_usage.php', '', 'admin');
    ok(!str_contains($out, 'PHPERR'), 'no PHP errors');
    ok(str_contains($out, 'Performance') && str_contains($out, '/vulnerabilities') && str_contains($out, '420 ms'), 'page timing shown');
    ok(str_contains($out, 'available of'), 'memory line shown');
});
