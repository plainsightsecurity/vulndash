<?php
declare(strict_types=1);

// Healthchecks.io monitoring: scripts/cron-run (pings around each cron job)
// and scripts/setup_healthchecks.php (one check per cron-run line, with the
// line's own schedule), both against the fake server in
// tests/fake_healthchecks.php.

use VulnDash\Lib\HealthchecksSetup;

const HC_CRONTAB = <<<'CRON'
HC_PING_KEY=test-ping-key
# --- Qualys syncs ---
10 0,12 * * *  /var/www/d/scripts/cron-run kb-sync php /var/www/d/scripts/sync_knowledge_base.php >> /var/log/vulndash/kb_sync.log 2>&1
18,48 * * * *  /var/www/d/scripts/cron-run host-detection-sync php /var/www/d/scripts/sync_host_detections.php >> /var/log/vulndash/detection_sync.log 2>&1
20 3 * * *  php /var/www/d/scripts/prune_history.php >> /var/log/vulndash/prune_history.log 2>&1
@hourly /var/www/d/scripts/cron-run odd-one php x.php
5 7 * * *  /var/www/d/scripts/cron-run Bad_Slug php y.php
CRON;

/** Starts the fake server, runs $fn(baseUrl), returns [$fn's result, requests seen]. */
function with_fake_hc(callable $fn): array
{
    $log = tempnam(sys_get_temp_dir(), 'vdhc');
    $port = random_int(20000, 40000);
    $proc = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", __DIR__ . '/../fake_healthchecks.php'],
        [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, null, getenv() + ['FAKE_HC_LOG' => $log]);
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
        usleep(100000);
    }
    try {
        $r = $fn("http://127.0.0.1:$port");
        return [$r, array_map(fn ($l) => json_decode($l, true), array_values(array_filter(explode("\n", (string)file_get_contents($log)))))];
    } finally {
        proc_terminate($proc);
        proc_close($proc);
        unlink($log);
    }
}

/** Runs scripts/cron-run with $env; returns [exit code, stdout, stderr]. */
function cron_run(array $args, array $env): array
{
    $proc = proc_open(array_merge([__DIR__ . '/../../scripts/cron-run'], $args), [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes, null, $env + ['PATH' => getenv('PATH')]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    return [proc_close($proc), $out, $err];
}

test('cron-run without a ping key just runs the job', function () {
    [$code, $out] = cron_run(['some-job', 'sh', '-c', 'echo hello; exit 3'], []);
    eq([$code, trim($out)], [3, 'hello']);
});

test('cron-run reports start and exit code, with the output, and keeps the job\'s own output and exit code', function () {
    [[$code, $out], $reqs] = with_fake_hc(fn (string $url) =>
        cron_run(['kb-sync', 'sh', '-c', 'echo line one; echo oops >&2; exit 2'], ['HC_PING_KEY' => 'k3y', 'HC_PING_URL' => $url]));
    eq($code, 2, 'exit code passed through');
    ok(str_contains($out, 'line one') && str_contains($out, 'oops'), "output still printed: $out");
    eq(count($reqs), 2, 'start + finish');
    ok((bool)preg_match('#^/k3y/kb-sync/start\?create=1&rid=[0-9a-f-]{36}$#', $reqs[0]['uri']), $reqs[0]['uri']);
    ok((bool)preg_match('#^/k3y/kb-sync/2\?create=1&rid=[0-9a-f-]{36}$#', $reqs[1]['uri']), $reqs[1]['uri']);
    eq(explode('rid=', $reqs[0]['uri'])[1], explode('rid=', $reqs[1]['uri'])[1], 'same run id');
    ok(str_contains($reqs[1]['body'], 'line one') && str_contains($reqs[1]['body'], 'oops'), 'output sent with the result');
});

test('cron-run sends only the last 10 KB of output, and 0 for success', function () {
    [[$code], $reqs] = with_fake_hc(fn (string $url) =>
        cron_run(['big', 'sh', '-c', 'head -c 30000 /dev/zero | tr "\0" a; echo END'], ['HC_PING_KEY' => 'k', 'HC_PING_URL' => $url]));
    eq($code, 0);
    ok(str_starts_with(explode('?', $reqs[1]['uri'])[0], '/k/big/0'), $reqs[1]['uri']);
    eq(strlen($reqs[1]['body']), 10000);
    ok(str_ends_with($reqs[1]['body'], "END\n"), 'the end of the output');
});

test('cron-run still runs the job when Healthchecks.io is unreachable', function () {
    [$code, $out, $err] = cron_run(['kb-sync', 'sh', '-c', 'echo ran; exit 0'], ['HC_PING_KEY' => 'k', 'HC_PING_URL' => 'http://127.0.0.1:9']);
    eq([$code, trim($out)], [0, 'ran']);
    ok(str_contains($err, "could not report 'start' for kb-sync"), $err);
});

test('the crontab parser finds cron-run lines and their schedules', function () {
    $p = HealthchecksSetup::parseCrontab(HC_CRONTAB);
    eq(array_column($p['checks'], 'slug'), ['kb-sync', 'host-detection-sync']);
    eq($p['checks'][1]['schedule'], '18,48 * * * *');
    eq($p['checks'][0]['command'], 'php /var/www/d/scripts/sync_knowledge_base.php', 'log redirect dropped');
    eq(count($p['warnings']), 2, implode(' | ', $p['warnings']));
    $body = HealthchecksSetup::payload($p['checks'][0]);
    eq([$body['tz'], $body['grace'], $body['unique'], $body['channels']], ['Europe/London', 4 * 3600, ['slug'], '*']);
    eq(HealthchecksSetup::payload($p['checks'][1])['grace'], 3600);
});

test('setup_healthchecks.php: dry run sends nothing, --confirm creates then updates', function () {
    $file = tempnam(sys_get_temp_dir(), 'vdcron');
    file_put_contents($file, HC_CRONTAB);
    $run = function (string $url, array $args) use ($file): array {
        $proc = proc_open(array_merge([PHP_BINARY, __DIR__ . '/../../scripts/setup_healthchecks.php', "--crontab=$file"], $args),
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, getenv() + ['HC_API_KEY' => 'rw-key', 'HC_API_URL' => "$url/api/v3/checks/"]);
        $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
        return [proc_close($proc), $out];
    };
    try {
        [$results, $reqs] = with_fake_hc(fn (string $url) => [$run($url, []), $run($url, ['--confirm']), $run($url, ['--confirm'])]);
    } finally {
        unlink($file);
    }
    [[$c0, $dry], [$c1, $first], [$c2, $second]] = $results;
    ok($c0 === 0 && str_contains($dry, 'WOULD SET  kb-sync') && str_contains($dry, 'Dry run: 2 check(s)'), $dry);
    ok($c1 === 0 && substr_count($first, 'CREATED') === 2, $first);
    ok($c2 === 0 && substr_count($second, 'UPDATED') === 2, $second);
    eq(count($reqs), 4, 'dry run made no requests');
    eq($reqs[0]['api_key'], 'rw-key');
    eq(json_decode($reqs[1]['body'], true)['schedule'], '18,48 * * * *');
});
