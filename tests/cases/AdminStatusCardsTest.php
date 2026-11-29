<?php
declare(strict_types=1);

// The "Email delivery" and "Qualys API" cards in the dashboard's status panel
// (src/Lib/MailDelivery.php, src/Lib/ApiHeadroom.php). Mailer is driven
// against a throwaway fake Resend server so the real send path is recorded.

use VulnDash\Lib\ApiHeadroom;
use VulnDash\Lib\Database;
use VulnDash\Lib\HistoryPruner;
use VulnDash\Lib\MailDelivery;
use VulnDash\Lib\Mailer;

/** Calls Mailer's private send() (the one place attempts are recorded). */
function mailer_send(): bool
{
    $m = new \ReflectionMethod(Mailer::class, 'send');
    return $m->invoke(null, 'someone@test', 'Someone', 'Subject', '<p>hi</p>', 'hi');
}

/** Runs $fn against a fake Resend that answers every request with $status / $body. */
function with_fake_resend(int $status, string $body, callable $fn): mixed
{
    $dir = sys_get_temp_dir() . '/vdresend' . bin2hex(random_bytes(4));
    mkdir($dir);
    file_put_contents("$dir/router.php", '<?php http_response_code(' . $status . '); header("Content-Type: application/json"); echo ' . var_export($body, true) . ';');
    $port = random_int(20000, 40000);
    $proc = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", "$dir/router.php"],
        [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
        usleep(100000);
    }
    set_config('resend.api_key', 're_test');
    set_config('resend.api_base', "http://127.0.0.1:$port");
    try {
        return $fn();
    } finally {
        set_config('resend.api_key', '');
        set_config('resend.api_base', null);
        proc_terminate($proc);
        proc_close($proc);
        unlink("$dir/router.php");
        rmdir($dir);
    }
}

function mail_log_rows(): array
{
    return Database::getConnection()->query('SELECT ok, error FROM mail_delivery_log ORDER BY id')->fetchAll(\PDO::FETCH_NUM);
}

test('email: no attempts is "never"; success, then failures, then recovery', function () {
    seed_estate();
    eq(MailDelivery::status()['state'], 'never');

    MailDelivery::record(true);
    $s = MailDelivery::status();
    eq([$s['state'], $s['sent_24h'], $s['failed_24h'], $s['last_error']], ['healthy', 1, 0, null]);

    MailDelivery::record(false, 'Resend refused it (HTTP 403): API key is invalid');
    MailDelivery::record(false, 'Resend refused it (HTTP 403): API key is invalid');
    $s = MailDelivery::status();
    eq([$s['state'], $s['failing_count'], $s['failed_24h'], $s['last_error']],
       ['failed', 2, 2, 'Resend refused it (HTTP 403): API key is invalid']);
    ok($s['failing_since'] !== null && $s['last_ok_at'] !== null, 'when it started failing, and the last success');

    MailDelivery::record(true);
    $s = MailDelivery::status();
    eq([$s['state'], $s['failing_count'], $s['sent_24h'], $s['failed_24h']], ['warning', 0, 2, 2], 'working again, but failures in the last 24h');
    ok(str_contains((string)$s['last_error'], 'HTTP 403'), 'the recent error is still shown');

    Database::getConnection()->exec('UPDATE mail_delivery_log SET attempted_at = NOW() - INTERVAL 25 HOUR WHERE ok = 0');
    eq(MailDelivery::status()['state'], 'healthy', 'failures older than 24h no longer count');
});

test('email: Mailer records real attempts - accepted, refused, unreachable, unconfigured - and not test captures', function () {
    seed_estate();
    ok(with_fake_resend(200, '{"id":"abc"}', fn () => mailer_send()), 'accepted');
    ok(!with_fake_resend(403, '{"statusCode":403,"message":"The from domain is not verified"}', fn () => mailer_send()), 'refused');
    set_config('resend.api_key', 're_test');
    set_config('resend.api_base', 'http://127.0.0.1:1');   // nothing listening
    ok(!mailer_send(), 'unreachable');
    set_config('resend.api_key', '');
    set_config('resend.api_base', null);
    ok(!mailer_send(), 'no key');

    $rows = mail_log_rows();
    eq(count($rows), 4);
    eq($rows[0], [1, null]);
    eq($rows[1], [0, 'Resend refused it (HTTP 403): The from domain is not verified'], 'Resend\'s message, not the raw body');
    ok($rows[2][0] === 0 && str_starts_with((string)$rows[2][1], "Couldn't reach Resend: "), (string)$rows[2][1]);
    eq($rows[3], [0, 'No Resend API key configured (resend.api_key)']);
    ok(!str_contains(json_encode($rows), 'someone@test'), 'no recipient stored');

    $log = tempnam(sys_get_temp_dir(), 'vdmail');
    putenv("VULNDASH_MAIL_LOG=$log");
    try {
        mailer_send();
    } finally {
        putenv('VULNDASH_MAIL_LOG');
        unlink($log);
    }
    eq(count(mail_log_rows()), 4, 'the test capture is not an attempt');
});

test('email: the log is pruned after 30 days', function () {
    seed_estate();
    MailDelivery::record(true);
    MailDelivery::record(false, 'old');
    Database::getConnection()->exec("UPDATE mail_delivery_log SET attempted_at = NOW() - INTERVAL 31 DAY WHERE error = 'old'");
    eq(HistoryPruner::run()['mail_log'], ['days' => 30, 'rows' => 1]);
    eq(mail_log_rows(), [[1, null]]);
});

/** One call-log row, $minsAgo minutes ago, with Qualys's "left" figure. */
function api_call(string $endpoint, ?string $version, ?int $remaining, int $minsAgo = 5): void
{
    Database::getConnection()->prepare('
        INSERT INTO qualys_api_call_log (endpoint, api_version, called_at, http_status, rate_limit_remaining, rate_limit_limit)
        VALUES (?, ?, NOW() - INTERVAL ? MINUTE, 200, ?, ?)
    ')->execute([$endpoint, $version, $minsAgo, $remaining, $remaining !== null ? 25 : null]);
}

test('API headroom: the tightest endpoint/version from the last 24h; thresholds', function () {
    seed_estate();
    eq(ApiHeadroom::summary()['state'], 'never');

    api_call('/fo/asset/host/vm/detection/', '3.0', 20, 60);
    api_call('/fo/asset/host/vm/detection/', '3.0', 12, 9);     // newest for 3.0: 12
    api_call('/fo/asset/host/', '4.0', 18);
    api_call('/fo/knowledge_base/vuln/', '2.0', 22);
    api_call('/fo/asset/host/', '5.0', 1, 25 * 60);             // over 24h old: ignored
    api_call('/qps/rest/2.0/search/am/hostasset', 'QPS', 0);    // QPS: not on this card
    api_call('/fo/scan/', '2.0', 0);                            // not a tracked endpoint
    $s = ApiHeadroom::summary();
    eq([$s['state'], $s['endpoint'], $s['version'], $s['remaining'], $s['limit']], ['healthy', 'Host Detection', '3.0', 12, 25]);

    api_call('/fo/asset/host/', '4.0', 5);
    eq([ApiHeadroom::summary()['state'], ApiHeadroom::summary()['endpoint']], ['warning', 'Host List'], 'at the low threshold (5)');
    set_config('alerts.api_budget_low_threshold', 3);
    eq(ApiHeadroom::summary()['state'], 'healthy', 'threshold from config');
    api_call('/fo/knowledge_base/vuln/', '2.0', 0);
    eq([ApiHeadroom::summary()['state'], ApiHeadroom::summary()['remaining']], ['failed', 0], 'none left');
});

test('dashboard: admins see both cards; clients see neither; the page survives a missing table', function () {
    seed_estate();
    MailDelivery::record(true);
    MailDelivery::record(false, 'Resend refused it (HTTP 403): API key is invalid');
    api_call('/fo/asset/host/vm/detection/', '3.0', 4);

    $page = render_page('dashboard.php');
    ok(!str_contains($page, 'PHPERR'), $page);
    ok(str_contains($page, 'Email delivery') && str_contains($page, 'sync-status-failed'), 'email card, failing');
    ok(str_contains($page, 'Resend refused it (HTTP 403): API key is invalid') && str_contains($page, 'are not going out'), 'with the error');
    ok(str_contains($page, 'Qualys API') && str_contains($page, 'Tightest: <strong>4</strong> of 25 left - Host Detection'), 'API card');
    ok(str_contains($page, 'Calls free up 24 hours after'), 'low: explains when it recovers');
    ok(str_contains($page, 'href="/admin/api_usage">API Usage</a>'), 'links to API Usage');

    $client = render_page('dashboard.php', '', 'client');
    ok(!str_contains($client, 'Email delivery') && !str_contains($client, 'Tightest:'), 'not for clients');

    $pdo = Database::getConnection();
    $pdo->exec('RENAME TABLE mail_delivery_log TO mail_delivery_log_away');
    try {
        $page = render_page('dashboard.php');
        ok(!str_contains($page, 'PHPERR') && !str_contains($page, 'Email delivery') && str_contains($page, 'Qualys API'),
           'before the migration: no email card, everything else fine');
    } finally {
        $pdo->exec('RENAME TABLE mail_delivery_log_away TO mail_delivery_log');
    }
});
