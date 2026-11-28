<?php
declare(strict_types=1);

// Forgot-password rate limits and response time floor
// (src/Lib/PasswordResetThrottle.php, public/forgot_password.php).
// render_page() submits from 127.0.0.1, and seed_estate()'s user 2 "client"
// has the email client@test.

use VulnDash\Lib\Database;
use VulnDash\Lib\PasswordResetThrottle;

/** Submits the forgot-password form with mail captured; returns [page output, emails sent, seconds taken]. */
function forgot_password_post(string $identifier): array
{
    $log = tempnam(sys_get_temp_dir(), 'vdmail');
    putenv("VULNDASH_MAIL_LOG=$log");
    try {
        $t = microtime(true);
        $out = render_page('forgot_password.php', '', 'anon', 'identifier=' . urlencode($identifier));
        $took = microtime(true) - $t;
        return [$out, array_values(array_filter(explode("\n", (string)file_get_contents($log)))), $took];
    } finally {
        putenv('VULNDASH_MAIL_LOG');
        unlink($log);
    }
}

const RESET_SENT_TEXT = 'If an account exists for that username or email';

test('a reset email is sent once, then a repeat within 5 minutes is skipped silently', function () {
    seed_estate();
    [$out, $mail] = forgot_password_post('client');
    ok(!str_contains($out, 'PHPERR'), 'no PHP errors: ' . $out);
    ok(str_contains($out, RESET_SENT_TEXT), 'generic confirmation');
    eq(count($mail), 1, 'first request emails');

    [$out, $mail] = forgot_password_post('client@test');
    ok(str_contains($out, RESET_SENT_TEXT), 'same confirmation when skipped');
    eq(count($mail), 0, 'second request within the cooldown sends nothing');

    $tokens = Database::getConnection()
        ->query('SELECT COUNT(*), SUM(used_at IS NULL) FROM password_reset_tokens WHERE user_id = 2')->fetch(\PDO::FETCH_NUM);
    eq([(int)$tokens[0], (int)$tokens[1]], [1, 1], 'first link not superseded, so it still works');

    $last = audit_rows(1)[0];
    eq([$last[0], $last[1], $last[3]], ['account.password_reset_requested', 'client', ['reason' => 'cooldown', 'email_sent' => false]]);
});

test('an unknown account gets the same page and takes at least the response floor', function () {
    seed_estate();
    [$out, $mail, $took] = forgot_password_post('nobody@example.com');
    ok(str_contains($out, RESET_SENT_TEXT), 'generic confirmation');
    eq($mail, [], 'nothing sent');
    ok($took >= PasswordResetThrottle::MIN_RESPONSE_SECONDS, "padded to the floor (took {$took}s)");
    eq((int)Database::getConnection()->query('SELECT COUNT(*) FROM password_reset_requests')->fetchColumn(), 1, 'counted against the IP');
});

test('no more than 3 reset links an hour per account, including admin-issued ones', function () {
    seed_estate();
    $pdo = Database::getConnection();
    $insert = $pdo->prepare("INSERT INTO password_reset_tokens (user_id, selector, token_hash, purpose, created_at, expires_at, used_at)
                             VALUES (2, :s, :h, 'reset', NOW() - INTERVAL :m MINUTE, NOW(), NOW())");
    foreach ([50, 30] as $i => $minutes) {
        $insert->execute(['s' => str_repeat((string)$i, 24), 'h' => str_repeat('0', 64), 'm' => $minutes]);
    }
    eq(PasswordResetThrottle::accountBlockReason(2), null, 'two in the last hour, none recent');
    $insert->execute(['s' => str_repeat('9', 24), 'h' => str_repeat('0', 64), 'm' => 10]);
    eq(PasswordResetThrottle::accountBlockReason(2), 'hourly_limit', 'third in the hour');
    $insert->execute(['s' => str_repeat('8', 24), 'h' => str_repeat('0', 64), 'm' => 2]);
    eq(PasswordResetThrottle::accountBlockReason(2), 'cooldown', 'one 2 minutes ago');

    $pdo->exec("UPDATE password_reset_tokens SET purpose = 'setup'");
    eq(PasswordResetThrottle::accountBlockReason(2), null, 'setup links do not count');
    eq(PasswordResetThrottle::accountBlockReason(1), null, 'other accounts unaffected');
});

test('an IP that has made 10 requests in 15 minutes is refused, whatever it asks for', function () {
    seed_estate();
    $pdo = Database::getConnection();
    $pdo->exec("INSERT INTO password_reset_requests (ip_address, requested_at) VALUES ('127.0.0.1', NOW() - INTERVAL 20 MINUTE)");
    for ($i = 0; $i < 9; $i++) {
        PasswordResetThrottle::recordRequest('127.0.0.1');
    }
    eq((int)$pdo->query("SELECT COUNT(*) FROM password_reset_requests WHERE requested_at < NOW() - INTERVAL 15 MINUTE")->fetchColumn(), 0, 'old row pruned');
    ok(!PasswordResetThrottle::isIpThrottled('127.0.0.1'), '9 in the window');
    PasswordResetThrottle::recordRequest('127.0.0.1');
    ok(PasswordResetThrottle::isIpThrottled('127.0.0.1'), '10 in the window');
    ok(!PasswordResetThrottle::isIpThrottled('10.9.9.9'), 'other IPs unaffected');
    ok(!PasswordResetThrottle::isIpThrottled(''), 'unknown IP never throttled');

    foreach (['client', 'nobody@example.com'] as $who) {
        [$out, $mail] = forgot_password_post($who);
        ok(str_contains($out, 'Too many reset requests'), "refused for $who");
        ok(!str_contains($out, RESET_SENT_TEXT), "no confirmation for $who");
        eq($mail, [], "nothing sent for $who");
    }
    eq(audit_rows(1)[0][0], 'account.password_reset_throttled');
    eq((int)$pdo->query('SELECT COUNT(*) FROM password_reset_tokens')->fetchColumn(), 0, 'no token issued');
    eq((int)$pdo->query('SELECT COUNT(*) FROM password_reset_requests')->fetchColumn(), 10, 'refused requests are not counted');
});

test('the response floor pads only what is left of it', function () {
    eq(PasswordResetThrottle::remainingPadMicroseconds(100.0, 100.5), (int)round((PasswordResetThrottle::MIN_RESPONSE_SECONDS - 0.5) * 1_000_000));
    eq(PasswordResetThrottle::remainingPadMicroseconds(100.0, 100.0 + PasswordResetThrottle::MIN_RESPONSE_SECONDS + 3), 0);
});

test('a reset link whose email failed is discarded, so asking again works straight away', function () {
    seed_estate();
    // No VULNDASH_MAIL_LOG and no resend.api_key in the test config, so the send fails.
    $out = render_page('forgot_password.php', '', 'anon', 'identifier=client');
    ok(str_contains($out, RESET_SENT_TEXT), 'same confirmation');
    eq((int)Database::getConnection()->query('SELECT COUNT(*) FROM password_reset_tokens')->fetchColumn(), 0, 'unsent link removed');
    eq(PasswordResetThrottle::accountBlockReason(2), null, 'not held back by the cooldown');
    [, $mail] = forgot_password_post('client');
    eq(count($mail), 1, 'the retry is sent');
});
