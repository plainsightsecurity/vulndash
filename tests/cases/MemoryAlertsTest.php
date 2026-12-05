<?php
declare(strict_types=1);

// Memory alerts (src/Lib/MemoryAlerts.php, run every 15 minutes by
// send_sync_alerts.php): low available memory or active swapping, sustained
// for two checks, emails admins once; reminders after 24h; one recovery email.

use VulnDash\Lib\MemoryAlerts as MA;
use VulnDash\Lib\ServerHealth;

function fake_mem(int $availMb, int $swapUsedMb = 0): array
{
    return ['mem_total' => 2048.0 * 1048576, 'mem_available' => $availMb * 1048576.0, 'swap_total' => 2560.0 * 1048576,
            'swap_used' => $swapUsedMb * 1048576.0, 'load' => [0.0, 0.0, 0.0], 'cpus' => 1, 'load_per_cpu' => 0.0];
}

function mem_mail(callable $fn): array
{
    $log = tempnam(sys_get_temp_dir(), 'vdmail');
    putenv("VULNDASH_MAIL_LOG=$log");
    try {
        $r = $fn();
        return [$r, array_values(array_filter(explode("\n", (string)file_get_contents($log))))];
    } finally {
        putenv('VULNDASH_MAIL_LOG');
        unlink($log);
    }
}

test('low memory alerts only after two checks in a row', function () {
    seed_estate();
    $t = time();
    $sw = ['in' => 1000, 'out' => 1000];
    eq(mem_mail(fn () => MA::check($t, false, fake_mem(250), $sw))[1], [], 'first low reading: no email yet');
    [$r, $mails] = mem_mail(fn () => MA::check($t + 900, false, fake_mem(240), $sw));
    eq(count($mails), 1, 'second low reading: emailed');
    ok(str_contains($r['problems'][0], 'low on memory') && str_contains($r['problems'][0], '240 MB available'), $r['problems'][0]);
    ok(str_contains($r['problems'][0], 'next plan up (4 GB)') && str_contains($r['problems'][0], 'normal load'), 'low-memory advice keeps the upgrade, after checking the cause');
    ok(MA::isAlerting(), 'alert open');
    eq(mem_mail(fn () => MA::check($t + 1800, false, fake_mem(240), $sw))[1], [], 'not repeated');
    eq(count(mem_mail(fn () => MA::check($t + 25 * 3600, false, fake_mem(240), $sw))[1]), 1, 'reminder after 24h');
});

test('a single spike never alerts', function () {
    seed_estate();
    $t = time();
    $sw = ['in' => 0, 'out' => 0];
    foreach ([250, 700, 250, 700, 250] as $i => $mb) {
        eq(mem_mail(fn () => MA::check($t + $i * 900, false, fake_mem($mb), $sw))[1], [], "reading $i");
    }
});

test('active swapping alerts even with memory available; idle swap does not', function () {
    seed_estate();
    $t = time();
    // 2.5 GB of swap in use but no pages moving: nothing.
    foreach (range(0, 3) as $i) {
        eq(mem_mail(fn () => MA::check($t + $i * 900, false, fake_mem(600, 2500), ['in' => 5000, 'out' => 5000]))[1], [], "idle swap $i");
    }
    // Then 100 pages/s for two intervals.
    $base = $t + 3 * 900;
    MA::check($base + 900, false, fake_mem(600, 2500), ['in' => 5000 + 45000, 'out' => 5000 + 45000]);
    [$r, $mails] = mem_mail(fn () => MA::check($base + 1800, false, fake_mem(600, 2500), ['in' => 50000 + 45000, 'out' => 50000 + 45000]));
    eq(count($mails), 1);
    ok(str_contains($r['problems'][0], 'swapping heavily') && str_contains($r['problems'][0], '100 pages/s'), $r['problems'][0]);
    // Swapping with memory to spare: points at a job, not a bigger plan (2026-12-03).
    ok(str_contains($r['problems'][0], 'Memory itself is not short') && str_contains($r['problems'][0], 'vm.swappiness'), 'swap-only advice');
    ok(!str_contains($r['problems'][0], 'next plan up (4 GB) is the fix'), 'no upgrade advice when memory is available');
});

test('recovers after two clear checks with room to spare, once', function () {
    seed_estate();
    $t = time();
    $sw = ['in' => 0, 'out' => 0];
    mem_mail(fn () => MA::check($t, false, fake_mem(200), $sw));
    mem_mail(fn () => MA::check($t + 900, false, fake_mem(200), $sw));
    ok(MA::isAlerting(), 'open');
    eq(mem_mail(fn () => MA::check($t + 1800, false, fake_mem(350), $sw))[1], [], '350 MB: above 300 but not 100 MB clear');
    eq(mem_mail(fn () => MA::check($t + 2700, false, fake_mem(450), $sw))[1], [], 'first clear check');
    [$r, $mails] = mem_mail(fn () => MA::check($t + 3600, false, fake_mem(450), $sw));
    eq([count($mails), str_starts_with($r['recoveries'][0] ?? '', 'Back to normal')], [1, true]);
    ok(!MA::isAlerting(), 'closed');
    eq(mem_mail(fn () => MA::check($t + 4500, false, fake_mem(450), $sw))[1], [], 'recovery sent once');
});

test('no recipient got it: tried again next run', function () {
    seed_estate();
    \VulnDash\Lib\Database::getConnection()->exec('UPDATE users SET is_admin = 0');
    $t = time();
    $sw = ['in' => 0, 'out' => 0];
    mem_mail(fn () => MA::check($t, false, fake_mem(200), $sw));
    mem_mail(fn () => MA::check($t + 900, false, fake_mem(200), $sw));
    ok(!MA::isAlerting(), 'not marked sent');
    \VulnDash\Lib\Database::getConnection()->exec('UPDATE users SET is_admin = 1 WHERE id = 1');
    eq(count(mem_mail(fn () => MA::check($t + 1800, false, fake_mem(200), $sw))[1]), 1, 'sent on the next run');
});

test('off switch and /proc parsing', function () {
    seed_estate();
    set_config('alerts.memory_low_mb', 0);
    $t = time();
    foreach (range(0, 2) as $i) {
        eq(MA::check($t + $i * 900, true, fake_mem(10), ['in' => 0, 'out' => 0])['problems'], [], "off $i");
    }
    eq(ServerHealth::swapCounters("nr_free_pages 1\npswpin 123\npswpout 456\n"), ['in' => 123, 'out' => 456]);
    eq(ServerHealth::swapCounters("nothing here"), null);
});

test('moderate swapping with memory to spare does not alert (5 Dec case)', function () {
    seed_estate();
    $t = time();
    // 65 pages/s for two intervals with 725 MB available: Linux making room for cache.
    $sw = fn (int $i) => ['in' => $i * 900 * 33, 'out' => $i * 900 * 32];
    foreach (range(0, 3) as $i) {
        eq(mem_mail(fn () => MA::check($t + $i * 900, false, fake_mem(725, 514), $sw($i)))[1], [], "725 MB free, reading $i");
    }
});

test('the same swapping alerts once available memory is under 600 MB', function () {
    seed_estate();
    $t = time();
    $sw = fn (int $i) => ['in' => $i * 900 * 33, 'out' => $i * 900 * 32];
    MA::check($t, false, fake_mem(500), $sw(0));
    MA::check($t + 900, false, fake_mem(500), $sw(1));
    [$r, $mails] = mem_mail(fn () => MA::check($t + 1800, false, fake_mem(500), $sw(2)));
    eq(count($mails), 1);
    ok(str_contains($r['problems'][0], 'swapping'), $r['problems'][0]);
});
