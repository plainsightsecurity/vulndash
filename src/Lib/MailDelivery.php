<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * Email delivery health (2026-11-29), for the "Email delivery" card in the
 * dashboard's status panel. Mailer::send() records every attempt here (when,
 * whether Resend accepted it, a short error) in mail_delivery_log - no
 * recipient, subject or body. If Resend starts refusing mail (revoked API
 * key, domain verification lapsed, Resend down), every alert, notification
 * and reset link fails quietly and the cron jobs still finish normally, so
 * neither the alert emails nor Healthchecks.io would notice. A dashboard card
 * still works when email doesn't.
 *
 * Card states:
 *   - failed:  the most recent attempt failed (it shows how many in a row,
 *              since when, and Resend's error)
 *   - warning: some attempts failed in the last 24 hours, but the most
 *              recent one worked
 *   - healthy: the most recent attempt worked and nothing failed in 24h
 *   - never:   nothing recorded yet (a quiet system, or before this shipped)
 * A quiet day with nothing to send is normal, not a problem.
 */
final class MailDelivery
{
    private const ERROR_MAX = 255;

    /**
     * Records one send attempt. Never throws: recording must not be what
     * breaks sending (or a page that sends).
     */
    public static function record(bool $ok, ?string $error = null): void
    {
        try {
            Database::getConnection()->prepare(
                'INSERT INTO mail_delivery_log (attempted_at, ok, error) VALUES (NOW(), :ok, :error)'
            )->execute([
                'ok'    => $ok ? 1 : 0,
                'error' => $error !== null ? mb_substr(trim($error), 0, self::ERROR_MAX) : null,
            ]);
        } catch (\Throwable $e) {
            error_log('MailDelivery: could not record a send attempt: ' . $e->getMessage());
        }
    }

    /**
     * @return array{state: string, sent_24h: int, failed_24h: int, last_ok_at: ?string,
     *               last_attempt_at: ?string, failing_since: ?string, failing_count: int, last_error: ?string}
     */
    public static function status(): array
    {
        $pdo = Database::getConnection();
        $counts = $pdo->query('
            SELECT COALESCE(SUM(ok = 1), 0) AS sent, COALESCE(SUM(ok = 0), 0) AS failed
            FROM mail_delivery_log WHERE attempted_at >= NOW() - INTERVAL 24 HOUR
        ')->fetch();
        $last = $pdo->query('SELECT attempted_at, ok, error FROM mail_delivery_log ORDER BY id DESC LIMIT 1')->fetch() ?: null;
        $lastOk = $pdo->query('SELECT MAX(attempted_at) FROM mail_delivery_log WHERE ok = 1')->fetchColumn();
        $lastOk = $lastOk !== false && $lastOk !== null ? (string)$lastOk : null;

        $result = [
            'state'           => 'never',
            'sent_24h'        => (int)$counts['sent'],
            'failed_24h'      => (int)$counts['failed'],
            'last_ok_at'      => $lastOk,
            'last_attempt_at' => $last !== null ? (string)$last['attempted_at'] : null,
            'failing_since'   => null,
            'failing_count'   => 0,
            'last_error'      => null,
        ];
        if ($last === null) {
            return $result;
        }
        if ((int)$last['ok'] === 0) {
            // The run of failures since the last success.
            $since = $pdo->prepare('
                SELECT MIN(attempted_at) AS first_fail, COUNT(*) AS n FROM mail_delivery_log
                WHERE ok = 0 AND id > COALESCE((SELECT MAX(id) FROM mail_delivery_log WHERE ok = 1), 0)
            ');
            $since->execute();
            $run = $since->fetch();
            $result['state'] = 'failed';
            $result['failing_since'] = (string)$run['first_fail'];
            $result['failing_count'] = (int)$run['n'];
            $result['last_error'] = $last['error'] !== null ? (string)$last['error'] : null;
        } elseif ($result['failed_24h'] > 0) {
            $result['state'] = 'warning';
            $err = $pdo->query('SELECT error FROM mail_delivery_log WHERE ok = 0 ORDER BY id DESC LIMIT 1')->fetchColumn();
            $result['last_error'] = $err !== false && $err !== null ? (string)$err : null;
        } else {
            $result['state'] = 'healthy';
        }
        return $result;
    }
}
