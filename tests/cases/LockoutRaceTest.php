<?php
declare(strict_types=1);

// Lockouts and throttles hold under parallel requests (2026-11-28). They used
// to read a counter, check the password or code, then write the counter back,
// so simultaneous attempts all read the same value: ten parallel wrong
// passwords recorded one failure and never locked the account. Each worker
// here is a separate PHP process with its own database connection, all
// released at the same instant (tests/race_worker.php).

use VulnDash\Lib\Database;
use VulnDash\Lib\MfaService;
use VulnDash\Lib\PasswordHasher;
use VulnDash\Lib\Totp;

/** array_count_values() in a fixed key order, so comparisons don't depend on which worker finished first. */
function tally(array $results): array
{
    $t = array_count_values($results);
    ksort($t);
    return $t;
}

/** Runs every $argSet as a race_worker.php process, all starting together; returns their outputs. */
function race(array $argSets): array
{
    $start = sprintf('%.3f', microtime(true) + 1.5);
    $procs = [];
    foreach ($argSets as $args) {
        $procs[] = proc_open(array_merge([PHP_BINARY, __DIR__ . '/../race_worker.php', $start], $args),
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        $outs[] = $pipes;
    }
    $results = [];
    foreach ($procs as $i => $p) {
        $results[] = trim(stream_get_contents($outs[$i][1]) . stream_get_contents($outs[$i][2]));
        proc_close($p);
    }
    return $results;
}

function user_row(int $id): array
{
    return Database::getConnection()->query("SELECT * FROM users WHERE id = $id")->fetch();
}

test('parallel wrong passwords lock the account after exactly 5 guesses', function () {
    seed_estate();
    Database::getConnection()->prepare('UPDATE users SET password_hash = :h WHERE id = 2')
        ->execute(['h' => PasswordHasher::hash('pw-123456789')]);
    $args = [];
    for ($i = 0; $i < 12; $i++) {
        $args[] = ['login', 'client', "wrong-$i", "10.20.30.$i"];   // separate IPs: only the account lockout applies
    }
    $results = race($args);
    eq(tally($results), ['failed' => 12], implode(' | ', $results));

    $u = user_row(2);
    eq((int)$u['failed_login_attempts'], 5, 'one count per real check, and no more checks once locked');
    ok($u['locked_until'] !== null && strtotime($u['locked_until']) > time(), 'locked');
    $reasons = array_count_values(array_map(fn ($r) => $r[3]['reason'] ?? '', array_filter(audit_rows(50), fn ($r) => $r[0] === 'auth.login_failed')));
    eq([$reasons['wrong password'] ?? 0, $reasons['account locked'] ?? 0], [5, 7], 'only 5 passwords were actually tried');
    eq(count(array_filter(audit_rows(50), fn ($r) => $r[0] === 'auth.account_locked')), 1, 'lock recorded once');
});

test('the per-IP throttle allows no more than 20 parallel attempts', function () {
    seed_estate();
    $args = [];
    for ($i = 0; $i < 28; $i++) {
        $args[] = ['login', "nobody-$i", 'whatever', '10.99.99.99'];
    }
    $results = race($args);
    eq(tally($results), ['failed' => 20, 'throttled' => 8], implode(' | ', $results));
    eq((int)Database::getConnection()->query("SELECT COUNT(*) FROM login_throttle WHERE ip_address = '10.99.99.99'")->fetchColumn(), 20, 'refused attempts not recorded');
});

test('a correct password still signs in, and resets the count', function () {
    seed_estate();
    $_SESSION = [];
    $_SERVER['REMOTE_ADDR'] = '10.1.1.1';
    Database::getConnection()->exec('UPDATE users SET failed_login_attempts = 4 WHERE id = 2');
    eq(\VulnDash\Lib\Auth::attemptLogin('client', 'pw-123456789'), \VulnDash\Lib\Auth::RESULT_SUCCESS, 'the 5th attempt, correct');
    $u = user_row(2);
    eq([(int)$u['failed_login_attempts'], $u['locked_until']], [0, null]);
    unset($_SERVER['REMOTE_ADDR']);
});

/** Enrols user 2 in two-factor and returns the secret. */
function enrol_mfa(): string
{
    $secret = Totp::generateSecret();
    Database::getConnection()->prepare('UPDATE users SET mfa_enabled = 1, mfa_secret = :s, mfa_confirmed_at = NOW() WHERE id = 2')
        ->execute(['s' => MfaService::encryptSecret($secret)]);
    return $secret;
}

test('parallel wrong two-factor codes lock after exactly 5 guesses', function () {
    seed_estate();
    $secret = enrol_mfa();
    $right = Totp::codeAt($secret, intdiv(time(), 30));
    $args = [];
    for ($i = 0; $i < 12; $i++) {
        $wrong = str_pad((string)(((int)$right + 1 + $i) % 1000000), 6, '0', STR_PAD_LEFT);
        $args[] = ['mfa', '2', $wrong];
    }
    $results = race($args);
    eq(tally($results), ['invalid' => 5, 'locked' => 7], implode(' | ', $results));
    $u = user_row(2);
    ok((int)$u['mfa_failed_attempts'] === 5 && $u['mfa_locked_until'] !== null, 'locked after 5');
    eq(MfaService::verifyLoginCode(2, $right), MfaService::VERIFY_LOCKED, 'even the right code waits out the lock');
});

test('one two-factor code can only be used once, even by parallel requests', function () {
    seed_estate();
    $secret = enrol_mfa();
    $code = Totp::codeAt($secret, intdiv(time() + 2, 30));   // the step current when the workers fire
    $results = race(array_fill(0, 8, ['mfa', '2', $code]));
    eq(array_count_values($results)['ok'] ?? 0, 1, implode(' | ', $results));
    // Refused replays count as failed attempts, so by now this may be a lock
    // rather than a plain "invalid" - either way, not accepted.
    ok(MfaService::verifyLoginCode(2, $code) !== MfaService::VERIFY_OK, 'and not again afterwards');
});
