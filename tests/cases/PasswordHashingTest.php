<?php
declare(strict_types=1);

// Password hashing (src/Lib/PasswordHasher.php): Argon2id for new hashes,
// old bcrypt hashes still accepted and upgraded on the next sign-in.
// seed_estate() stores user 2 "client" with a bcrypt cost-10 hash of
// "pw-123456789", the same as every account made before this change.

use VulnDash\Lib\Auth;
use VulnDash\Lib\Database;
use VulnDash\Lib\PasswordHasher;
use VulnDash\Lib\UserRepository;

function stored_hash(int $userId): string
{
    $stmt = Database::getConnection()->prepare('SELECT password_hash FROM users WHERE id = :id');
    $stmt->execute(['id' => $userId]);
    return (string)$stmt->fetchColumn();
}

test('new hashes are Argon2id (bcrypt cost 12 without it) and verify', function () {
    $hash = PasswordHasher::hash('correct horse battery');
    ok(str_starts_with($hash, defined('PASSWORD_ARGON2ID') ? '$argon2id$v=19$m=65536,t=4,p=1$' : '$2y$12$'), "algorithm and options: $hash");
    ok(password_verify('correct horse battery', $hash), 'verifies');
    ok(!password_verify('wrong', $hash), 'rejects a wrong password');
    ok(!PasswordHasher::needsRehash($hash), 'current hash needs no rehash');
    ok(PasswordHasher::needsRehash(password_hash('x', PASSWORD_BCRYPT, ['cost' => 10])), 'old bcrypt needs a rehash');
});

test('the dummy hash matches the current algorithm and options, so unknown usernames take as long as real ones', function () {
    ok(!PasswordHasher::needsRehash(PasswordHasher::dummyHash()), 'regenerate PasswordHasher::DUMMY_HASHES to match the options');
});

test('signing in with an old bcrypt hash upgrades it without signing other sessions out', function () {
    seed_estate();
    $_SESSION = [];
    $old = stored_hash(2);
    $epoch = UserRepository::getSessionEpoch(2);
    ok(str_starts_with($old, '$2y$10$'), 'seeded as bcrypt cost 10');

    eq(Auth::attemptLogin('client', 'wrong-password'), Auth::RESULT_FAILED);
    eq(stored_hash(2), $old, 'a wrong password changes nothing');

    eq(Auth::attemptLogin('client', 'pw-123456789'), Auth::RESULT_SUCCESS);
    $new = stored_hash(2);
    ok($new !== $old && !PasswordHasher::needsRehash($new), "upgraded: $new");
    ok(password_verify('pw-123456789', $new), 'same password');
    eq(UserRepository::getSessionEpoch(2), $epoch, 'session epoch untouched');

    $_SESSION = [];
    eq(Auth::attemptLogin('client', 'pw-123456789'), Auth::RESULT_SUCCESS, 'still signs in');
    eq(stored_hash(2), $new, 'not rehashed again');
});

test('a password reset stores a current hash', function () {
    seed_estate();
    UserRepository::resetPassword(1, 'a-brand-new-password');
    ok(!PasswordHasher::needsRehash(stored_hash(1)) && password_verify('a-brand-new-password', stored_hash(1)), 'reset');
});

test('every failed sign-in takes at least half a second, so old hashes and unknown names look alike', function () {
    seed_estate();
    $_SESSION = [];
    foreach (['nobody-here' => 'no such account', 'client' => 'wrong password (old bcrypt hash)'] as $who => $label) {
        $t = microtime(true);
        eq(Auth::attemptLogin($who, 'wrong-password'), Auth::RESULT_FAILED);
        $took = microtime(true) - $t;
        ok($took >= 0.5, "$label took {$took}s");
    }
});
