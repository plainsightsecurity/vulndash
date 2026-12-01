<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * How long each page takes to build (2026-12-02), for the Performance part
 * of the API Usage page's Server panel - slow pages are one of the signs the
 * server needs a bigger plan. Table: database/migrations/2026-12-02-add-page-timing.sql.
 *
 * bootstrap.php calls start() on every web request; the timing is recorded
 * at shutdown, after the page has been built, as running totals per page per
 * day (one upsert per request). "page" is the script that ran (SCRIPT_NAME,
 * e.g. /vulnerabilities), never the query string. Best-effort like the audit
 * log: a failed write is ignored, never shown to the user.
 */
final class PageTiming
{
    /** A request taking this long or more counts as slow. */
    public const SLOW_MS = 2000;

    private const RETENTION_DAYS = 35;

    public static function start(): void
    {
        $startedAt = (float)($_SERVER['REQUEST_TIME_FLOAT'] ?? microtime(true));
        $script = (string)($_SERVER['SCRIPT_NAME'] ?? '');
        if ($script === '') {
            return;
        }
        register_shutdown_function(static function () use ($startedAt, $script): void {
            self::record($script, (int)round((microtime(true) - $startedAt) * 1000));
        });
    }

    /** "/admin/users.php" -> "/admin/users"; the clean URL people see. */
    public static function pageName(string $script): string
    {
        $page = preg_replace('/\.php$/', '', $script) ?? $script;
        return mb_substr($page === '/index' ? '/' : $page, 0, 100);
    }

    public static function record(string $script, int $ms, ?string $day = null): void
    {
        try {
            $ms = max(0, $ms);
            Database::getConnection()->prepare(
                'INSERT INTO page_timing (day, page, requests, total_ms, max_ms, slow)
                 VALUES (:day, :page, 1, :ms1, :ms2, :slow)
                 ON DUPLICATE KEY UPDATE
                     requests = requests + 1,
                     total_ms = total_ms + VALUES(total_ms),
                     max_ms   = GREATEST(max_ms, VALUES(max_ms)),
                     slow     = slow + VALUES(slow)'
            )->execute([
                'day'  => $day ?? date('Y-m-d'),
                'page' => self::pageName($script),
                'ms1'  => $ms,
                'ms2'  => $ms,
                'slow' => $ms >= self::SLOW_MS ? 1 : 0,
            ]);
            if (random_int(1, 500) === 1) {
                Database::getConnection()->exec(
                    'DELETE FROM page_timing WHERE day < CURDATE() - INTERVAL ' . self::RETENTION_DAYS . ' DAY'
                );
            }
        } catch (\Throwable) {
            // Timing is a nice-to-have; never let it affect the page.
        }
    }

    /**
     * Pages over the last $days days, slowest on average first.
     *
     * @return array<int, array{page: string, requests: int, avg_ms: int, max_ms: int, slow: int}>
     */
    public static function slowest(int $days = 7, int $limit = 8): array
    {
        $stmt = Database::getConnection()->prepare(
            'SELECT page, SUM(requests) AS requests, SUM(total_ms) / SUM(requests) AS avg_ms, MAX(max_ms) AS max_ms, SUM(slow) AS slow
             FROM page_timing
             WHERE day >= CURDATE() - INTERVAL :days DAY
             GROUP BY page
             ORDER BY avg_ms DESC
             LIMIT ' . max(1, $limit)
        );
        $stmt->execute(['days' => max(1, $days) - 1]);
        return array_map(static fn (array $r): array => [
            'page'     => (string)$r['page'],
            'requests' => (int)$r['requests'],
            'avg_ms'   => (int)round((float)$r['avg_ms']),
            'max_ms'   => (int)$r['max_ms'],
            'slow'     => (int)$r['slow'],
        ], $stmt->fetchAll());
    }
}
