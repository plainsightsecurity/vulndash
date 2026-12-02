<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * Disk space, database size and - since 2026-12-02 - memory, load and sync
 * durations (the signs the server needs a bigger plan), for the API Usage page's Server
 * panel, the dashboard's status panel and the admin disk alerts
 * (ServerHealthAlerts). A full disk stops MySQL, the cron logs and the
 * nightly backups all at once, and nothing else here would notice.
 *
 * Disks: the filesystems holding the places this app depends on - the root
 * filesystem, MySQL's data directory (@@datadir), the app itself, its logs
 * and the backup staging area - each listed once however many of those it
 * holds (grouped by device). Works as www-data: statvfs() and stat() need
 * no read access to MySQL's own directory. Extra paths can be added with
 * alerts.disk_paths.
 *
 * Database: total and largest tables, with information_schema's size cache
 * switched off for this one query (MySQL 8 otherwise reports sizes up to a
 * day old - information_schema_stats_expiry).
 */
final class ServerHealth
{
    public const DEFAULT_WARN_PERCENT = 85;

    /** Back below this many points under the warning level counts as fixed, so a disk hovering at the line doesn't flap. */
    public const RECOVERY_MARGIN = 5;

    public static function warnPercent(): int
    {
        return min(99, max(50, (int)(Config::get('alerts.disk_warn_percent') ?? self::DEFAULT_WARN_PERCENT)));
    }

    /**
     * @return array<int, array{mount: string, holds: string[], total: float, free: float, used_pct: float}>
     *         one per filesystem, fullest first
     */
    public static function filesystems(): array
    {
        $candidates = [
            '/'                   => 'system',
            self::mysqlDatadir()  => 'MySQL data',
            dirname(__DIR__, 2)   => 'the app',
            '/var/log/vulndash'   => 'cron logs',
            '/var/backups'        => 'backups',
        ];
        foreach ((array)(Config::get('alerts.disk_paths') ?? []) as $extra) {
            $candidates[(string)$extra] = (string)$extra;
        }

        $byDevice = [];
        foreach ($candidates as $path => $what) {
            if ($path === '' || !file_exists($path)) {
                continue;
            }
            $st = @stat($path);
            $total = @disk_total_space($path);
            $free = @disk_free_space($path);
            if ($st === false || $total === false || $free === false || $total <= 0) {
                continue;
            }
            $dev = (string)$st['dev'];
            if (!isset($byDevice[$dev])) {
                $byDevice[$dev] = [
                    'mount'    => self::mountPointOf($path),
                    'holds'    => [],
                    'total'    => (float)$total,
                    'free'     => (float)$free,
                    'used_pct' => round(100 * (1 - $free / $total), 1),
                ];
            }
            $byDevice[$dev]['holds'][] = $what;
        }
        $list = array_values($byDevice);
        usort($list, static fn (array $a, array $b): int => $b['used_pct'] <=> $a['used_pct']);
        return $list;
    }

    /**
     * @return array{total: float, tables: array<int, array{name: string, bytes: float, rows: int}>}
     *         tables: the $top largest
     */
    public static function databaseSize(int $top = 8): array
    {
        $pdo = Database::getConnection();
        try {
            $pdo->exec('SET SESSION information_schema_stats_expiry = 0');
        } catch (\PDOException) {
            // Older server or no permission: cached figures are still useful.
        }
        $rows = $pdo->query("
            SELECT table_name AS name, COALESCE(data_length, 0) + COALESCE(index_length, 0) AS bytes, COALESCE(table_rows, 0) AS est_rows
            FROM information_schema.tables
            WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'
            ORDER BY bytes DESC
        ")->fetchAll();
        $total = 0.0;
        foreach ($rows as $r) {
            $total += (float)$r['bytes'];
        }
        return [
            'total'  => $total,
            'tables' => array_map(static fn (array $r): array => ['name' => (string)$r['name'], 'bytes' => (float)$r['bytes'], 'rows' => (int)$r['est_rows']],
                array_slice($rows, 0, $top)),
        ];
    }

    /** Below this much available memory the server is short of RAM - one of the upgrade signs. */
    public const LOW_MEMORY_BYTES = 300 * 1024 * 1024;

    /**
     * Memory, swap and load right now, from /proc (readable by www-data).
     * load_per_cpu is the 15-minute load average divided by the CPU count:
     * steadily above 1 means work is queueing for the CPU.
     *
     * @return array{mem_total: float, mem_available: float, swap_total: float, swap_used: float,
     *               load: array{0: float, 1: float, 2: float}, cpus: int, load_per_cpu: float}|null
     *         null if /proc can't be read (not Linux)
     */
    public static function memoryAndLoad(?string $meminfo = null, ?string $loadavg = null, ?int $cpus = null): ?array
    {
        $meminfo ??= @file_get_contents('/proc/meminfo') ?: null;
        $loadavg ??= @file_get_contents('/proc/loadavg') ?: null;
        if ($meminfo === null || $loadavg === null) {
            return null;
        }
        $kb = [];
        foreach (explode("\n", $meminfo) as $line) {
            if (preg_match('/^(\w+):\s+(\d+)\s*kB/', $line, $m)) {
                $kb[$m[1]] = (float)$m[2] * 1024;
            }
        }
        $load = array_map('floatval', array_slice(preg_split('/\s+/', trim($loadavg)) ?: [], 0, 3)) + [0.0, 0.0, 0.0];
        $cpus ??= self::cpuCount();
        return [
            'mem_total'     => $kb['MemTotal'] ?? 0.0,
            'mem_available' => $kb['MemAvailable'] ?? ($kb['MemFree'] ?? 0.0),
            'swap_total'    => $kb['SwapTotal'] ?? 0.0,
            'swap_used'     => max(0.0, ($kb['SwapTotal'] ?? 0.0) - ($kb['SwapFree'] ?? 0.0)),
            'load'          => [$load[0], $load[1], $load[2]],
            'cpus'          => $cpus,
            'load_per_cpu'  => round($load[2] / max(1, $cpus), 2),
        ];
    }

    /**
     * Cumulative pages swapped in and out since boot, from /proc/vmstat. The
     * memory alert compares two readings to see whether the server is
     * actively swapping (pages moving in and out now), which is what
     * actually slows a server down - swap that's merely in use is idle
     * memory parked on disk and costs nothing.
     *
     * @return array{in: int, out: int}|null
     */
    public static function swapCounters(?string $vmstat = null): ?array
    {
        $vmstat ??= @file_get_contents('/proc/vmstat') ?: null;
        if ($vmstat === null
            || !preg_match('/^pswpin\s+(\d+)/m', $vmstat, $in)
            || !preg_match('/^pswpout\s+(\d+)/m', $vmstat, $out)) {
            return null;
        }
        return ['in' => (int)$in[1], 'out' => (int)$out[1]];
    }

    private static function cpuCount(): int
    {
        $n = preg_match_all('/^processor\s*:/m', (string)@file_get_contents('/proc/cpuinfo'));
        return max(1, (int)$n);
    }

    /**
     * How long each kind of sync took over the last $days days, against the
     * $days before that - a sync that keeps getting slower is the other early
     * sign of outgrowing the server. Successful runs only; runs the host
     * sync's auto interval skips write no sync_log row, so they don't count.
     *
     * @return array<int, array{type: string, runs: int, typical: ?int, longest: ?int, last: ?int, typical_before: ?int}>
     *         seconds; typical = median
     */
    public static function syncDurations(int $days = 7, ?int $now = null): array
    {
        $now ??= time();
        $stmt = Database::getConnection()->prepare(
            "SELECT sync_type, started_at, TIMESTAMPDIFF(SECOND, started_at, completed_at) AS secs
             FROM sync_log
             WHERE status = 'success' AND completed_at IS NOT NULL AND started_at >= :since
             ORDER BY started_at"
        );
        $stmt->execute(['since' => date('Y-m-d H:i:s', $now - 2 * $days * 86400)]);

        $cut = date('Y-m-d H:i:s', $now - $days * 86400);
        $recent = $before = $last = [];
        foreach ($stmt->fetchAll() as $r) {
            $type = (string)$r['sync_type'];
            $secs = max(0, (int)$r['secs']);
            if ((string)$r['started_at'] >= $cut) {
                $recent[$type][] = $secs;
                $last[$type] = $secs;
            } else {
                $before[$type][] = $secs;
            }
        }

        $median = static function (array $v): ?int {
            if ($v === []) {
                return null;
            }
            sort($v);
            $n = count($v);
            return (int)round($n % 2 ? $v[intdiv($n, 2)] : ($v[$n / 2 - 1] + $v[$n / 2]) / 2);
        };

        $out = [];
        foreach (array_unique(array_merge(array_keys($recent), array_keys($before))) as $type) {
            $out[] = [
                'type'           => $type,
                'runs'           => count($recent[$type] ?? []),
                'typical'        => $median($recent[$type] ?? []),
                'longest'        => isset($recent[$type]) ? max($recent[$type]) : null,
                'last'           => $last[$type] ?? null,
                'typical_before' => $median($before[$type] ?? []),
            ];
        }
        usort($out, static fn (array $a, array $b): int => $b['runs'] <=> $a['runs']);
        return $out;
    }

    /** e.g. "45s", "3m 20s", "1h 05m". */
    public static function duration(?int $secs): string
    {
        if ($secs === null) {
            return '-';
        }
        if ($secs < 60) {
            return $secs . 's';
        }
        if ($secs < 3600) {
            return intdiv($secs, 60) . 'm ' . str_pad((string)($secs % 60), 2, '0', STR_PAD_LEFT) . 's';
        }
        return intdiv($secs, 3600) . 'h ' . str_pad((string)intdiv($secs % 3600, 60), 2, '0', STR_PAD_LEFT) . 'm';
    }

    /** e.g. "3.1 GB". */
    public static function bytes(float $b): string
    {
        foreach (['TB' => 1024 ** 4, 'GB' => 1024 ** 3, 'MB' => 1024 ** 2, 'KB' => 1024] as $unit => $size) {
            if ($b >= $size) {
                return number_format($b / $size, $b / $size >= 100 ? 0 : 1) . ' ' . $unit;
            }
        }
        return number_format($b) . ' B';
    }

    private static function mysqlDatadir(): string
    {
        try {
            $d = Database::getConnection()->query('SELECT @@datadir')->fetchColumn();
            return is_string($d) ? rtrim($d, '/') : '';
        } catch (\Throwable) {
            return '';
        }
    }

    /** The mount point a path lives on, from /proc/mounts (longest matching prefix). */
    private static function mountPointOf(string $path): string
    {
        $real = realpath($path) ?: $path;
        $best = '/';
        foreach (@file('/proc/mounts', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $mp = str_replace('\040', ' ', (string)(explode(' ', $line)[1] ?? ''));
            if ($mp !== '' && ($real === $mp || str_starts_with($real, rtrim($mp, '/') . '/')) && strlen($mp) > strlen($best)) {
                $best = $mp;
            }
        }
        return $best;
    }
}
