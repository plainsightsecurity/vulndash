<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * The one place account passwords are hashed (2026-11-28). Previously each
 * caller used password_hash(PASSWORD_BCRYPT) at PHP 8.3's default cost of
 * 10, below current guidance.
 *
 * Argon2id, with its parameters pinned here rather than left to PHP's
 * defaults so a PHP upgrade can't silently change them (and with them the
 * DUMMY_HASHES below). 64 MiB / 4 passes / 1 thread is PHP's own default and
 * above OWASP's minimum; about 0.2s a hash on this class of server, which the
 * login throttles make irrelevant to a real user. If a server's PHP was built
 * without Argon2, bcrypt at cost 12 is used instead.
 *
 * Existing hashes keep working: password_verify() reads the algorithm from
 * the hash itself, and Auth::attemptLogin() upgrades a stored hash to the
 * current algorithm on the next successful sign-in (needsRehash()). Accounts
 * nobody signs into keep their old bcrypt hash until they do.
 */
final class PasswordHasher
{
    private const ARGON2ID_OPTIONS = ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 1];
    private const BCRYPT_OPTIONS   = ['cost' => 12];

    // Valid hashes of throwaway random strings nobody knows, one per
    // algorithm, made with exactly the options above. Auth::attemptLogin()
    // verifies against one on the "no such account" path so it takes as long
    // as a real wrong password - otherwise response time reveals which
    // usernames exist. If the options above change, regenerate these to
    // match (tests/cases/PasswordHashingTest.php fails until you do).
    private const DUMMY_HASHES = [
        'argon2id' => '$argon2id$v=19$m=65536,t=4,p=1$enpYWkI1bm1MSHFDUjYzRQ$WxyyvLrj3WPcKAPtMCrog1+p85AjsqCuHYLMZn5FEVI',
        '2y'       => '$2y$12$9xglT1N/MUmitixnKEOsmuaYKQHRM2FjFhCC4TON.F9jQFA8RUyVS',
    ];

    public static function hash(string $password): string
    {
        return password_hash($password, self::algorithm(), self::options());
    }

    /** True if $hash was made with an older algorithm or weaker options and should be replaced. */
    public static function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, self::algorithm(), self::options());
    }

    /** Spends one real verification's worth of time and always fails - see DUMMY_HASHES. */
    public static function verifyDummy(string $password): void
    {
        password_verify($password, self::dummyHash());
    }

    public static function dummyHash(): string
    {
        return self::DUMMY_HASHES[self::algorithm()];
    }

    private static function algorithm(): string
    {
        return defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    }

    /** @return array<string, int> */
    private static function options(): array
    {
        return self::algorithm() === PASSWORD_BCRYPT ? self::BCRYPT_OPTIONS : self::ARGON2ID_OPTIONS;
    }
}
