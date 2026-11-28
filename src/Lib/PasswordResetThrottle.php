<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * Rate limiting and timing equalisation for the forgot-password form
 * (public/forgot_password.php), added 2026-11-28. Before this, every POST
 * emailed a fresh link, so the form could be used to flood someone's inbox,
 * and a real account answered noticeably slower than a made-up one (the
 * Resend call runs before the page is returned) - enough to tell which
 * usernames and emails exist despite the identical wording.
 *
 * Three layers:
 *
 * 1. Per IP (password_reset_requests): at most IP_MAX_REQUESTS submissions
 *    per IP_WINDOW_SECONDS, counted whether or not the identifier matched an
 *    account, so the block itself says nothing about which accounts exist.
 *    A blocked IP is told so plainly - that message is the same for every
 *    identifier. Same REMOTE_ADDR-only keying and shared-NAT tradeoff as
 *    LoginThrottleRepository, which is why the limit is generous.
 *
 * 2. Per account (password_reset_tokens, which keeps used/superseded rows):
 *    no new reset link within ACCOUNT_COOLDOWN_SECONDS of the last one, and
 *    at most ACCOUNT_MAX_PER_HOUR an hour - links issued by an admin or
 *    organisation admin count too. Silent on purpose: the requester sees the
 *    usual "if an account exists" page, because a visible "already sent"
 *    would confirm the account. The earlier link isn't invalidated when a
 *    request is skipped, so it still works.
 *
 * 3. Response time floor: every accepted request takes at least
 *    MIN_RESPONSE_SECONDS, real account or not, so the email send is hidden
 *    inside it. Residual gap, deliberately accepted: if Resend itself takes
 *    longer than the floor (its timeout is 15s), that one response is slower.
 *    Closing that fully means sending after the response (no
 *    fastcgi_finish_request() under mod_php) or queueing the email for cron,
 *    which would delay every reset link - not worth it for an occasional
 *    slow send that an attacker can't trigger at will.
 */
final class PasswordResetThrottle
{
    // Tune here. Per-IP is aimed at scripted volume, not a person retrying.
    private const IP_WINDOW_SECONDS       = 900;  // 15 minutes
    private const IP_MAX_REQUESTS         = 10;   // submissions per IP within the window
    private const ACCOUNT_COOLDOWN_SECONDS = 300; // 5 minutes between links to one account
    private const ACCOUNT_MAX_PER_HOUR    = 3;
    public const MIN_RESPONSE_SECONDS     = 2.0;

    /**
     * Records one forgot-password submission from this IP and says whether it
     * may go ahead: false once the window already holds IP_MAX_REQUESTS (the
     * same per-IP lock as LoginThrottleRepository::claimAttempt()). Old rows
     * are pruned as it goes. An empty IP is never throttled.
     */
    public static function claimRequest(string $ip): bool
    {
        if ($ip === '') {
            return true;
        }
        $pdo = Database::getConnection();

        // A per-IP MySQL lock makes count-then-record one step, so parallel
        // requests from the same IP queue here and each sees the others'
        // rows (2026-11-28). The lock is per connection and released below,
        // or by MySQL if the request dies. Not getting it within 5 seconds
        // means something is hammering this IP: refuse.
        $lock = $pdo->prepare('SELECT GET_LOCK(:name, 5)');
        $lock->execute(['name' => 'vd_reset_ip:' . $ip]);
        if ((int)$lock->fetchColumn() !== 1) {
            return false;
        }
        try {
            $stmt = $pdo->prepare(
                'SELECT COUNT(*) FROM password_reset_requests
                 WHERE ip_address = :ip AND requested_at > (NOW() - INTERVAL :secs SECOND)'
            );
            $stmt->bindValue('ip', $ip);
            $stmt->bindValue('secs', self::IP_WINDOW_SECONDS, \PDO::PARAM_INT);
            $stmt->execute();
            if ((int)$stmt->fetchColumn() >= self::IP_MAX_REQUESTS) {
                return false;   // refused attempts aren't recorded, so they don't extend the block
            }
            $pdo->prepare('INSERT INTO password_reset_requests (ip_address) VALUES (:ip)')
                ->execute(['ip' => $ip]);
        } finally {
            $pdo->prepare('SELECT RELEASE_LOCK(:name)')->execute(['name' => 'vd_reset_ip:' . $ip]);
        }

        $prune = $pdo->prepare(
            'DELETE FROM password_reset_requests WHERE requested_at < (NOW() - INTERVAL :secs SECOND)'
        );
        $prune->bindValue('secs', self::IP_WINDOW_SECONDS, \PDO::PARAM_INT);
        $prune->execute();

        return true;
    }

    /**
     * Whether another reset link may be sent to this account now.
     *
     * @return string|null null if it may, otherwise the reason it's skipped
     *                     ('cooldown' or 'hourly_limit') for the audit log
     */
    public static function accountBlockReason(int $userId): ?string
    {
        $stmt = Database::getConnection()->prepare(
            "SELECT COALESCE(SUM(created_at > (NOW() - INTERVAL :cool SECOND)), 0) AS recent,
                    COUNT(*) AS last_hour
             FROM password_reset_tokens
             WHERE user_id = :id AND purpose = 'reset' AND created_at > (NOW() - INTERVAL 1 HOUR)"
        );
        $stmt->bindValue('cool', self::ACCOUNT_COOLDOWN_SECONDS, \PDO::PARAM_INT);
        $stmt->bindValue('id', $userId, \PDO::PARAM_INT);
        $stmt->execute();
        $row = $stmt->fetch(\PDO::FETCH_ASSOC) ?: ['recent' => 0, 'last_hour' => 0];

        if ((int)$row['recent'] > 0) {
            return 'cooldown';
        }
        if ((int)$row['last_hour'] >= self::ACCOUNT_MAX_PER_HOUR) {
            return 'hourly_limit';
        }
        return null;
    }

    /** Microseconds still to wait so a request started at $startedAt takes at least MIN_RESPONSE_SECONDS. */
    public static function remainingPadMicroseconds(float $startedAt, float $now): int
    {
        return max(0, (int)round((self::MIN_RESPONSE_SECONDS - ($now - $startedAt)) * 1_000_000));
    }

    /** Sleeps out the rest of the response time floor. */
    public static function padResponse(float $startedAt): void
    {
        $wait = self::remainingPadMicroseconds($startedAt, microtime(true));
        if ($wait > 0) {
            usleep($wait);
        }
    }
}
