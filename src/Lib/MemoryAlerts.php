<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * Emails admins when the server is short of memory (2026-12-02), checked
 * every 15 minutes by scripts/send_sync_alerts.php alongside the disk check,
 * so it needs no cron line of its own. Two signs, either of which counts:
 *
 *   - low:      available memory under alerts.memory_low_mb (default 300 MB)
 *   - swapping: pages moving in and out of swap at alerts.swap_pages_per_sec
 *               or more (default 25, about 100 KB/s), averaged since the
 *               last check. Swap that's merely in use doesn't count: that's
 *               idle memory parked on disk and costs nothing. Since
 *               2026-12-05, swapping only counts when it matters: available
 *               memory is also under twice the low threshold (600 MB by
 *               default), or the swapping is SWAP_HEAVY_FACTOR times the
 *               limit (100 pages/s by default). With plenty of memory free,
 *               moderate swapping is just Linux making room for disk cache
 *               while a big job (the midday knowledge base sync then the
 *               KEV / EPSS rebuild, on 5 Dec at 65 pages/s with 725 MB
 *               available) reads a lot - harmless, and not worth an email.
 *
 * It has to last for two checks in a row (about half an hour) before an
 * email goes out, so a one-off spike during a sync or the nightly backup
 * doesn't alert. Reminders every alerts.sync_reminder_hours (default 24)
 * while it lasts; one "back to normal" email after two clear checks with
 * at least 100 MB to spare above the threshold. If nobody received the
 * email the state isn't advanced, so the next run tries again. State in
 * sync_state 'memory_alerts'. alerts.memory_low_mb => 0 turns it off.
 */
final class MemoryAlerts
{
    public const DEFAULT_LOW_MB = 300;
    public const DEFAULT_SWAP_PAGES_PER_SEC = 25;
    /** Swapping alone counts if available memory is under this many times the low threshold... */
    public const SWAP_MEMORY_FACTOR = 2;
    /** ...or if it's this many times alerts.swap_pages_per_sec, however much memory is free. */
    public const SWAP_HEAVY_FACTOR = 4;
    public const STREAK = 2;
    private const RECOVERY_MARGIN_MB = 100;

    public static function lowMb(): int
    {
        return max(0, (int)(Config::get('alerts.memory_low_mb') ?? self::DEFAULT_LOW_MB));
    }

    /**
     * @param array<string, mixed>|null $mem  ServerHealth::memoryAndLoad() (tests pass their own)
     * @param array{in:int, out:int}|null $swap ServerHealth::swapCounters() (tests pass their own)
     * @return array{problems: string[], recoveries: string[], sent_to: string[]}
     */
    public static function check(?int $now = null, bool $dryRun = false, ?array $mem = null, ?array $swap = null): array
    {
        $now ??= time();
        $result = ['problems' => [], 'recoveries' => [], 'sent_to' => []];
        $lowMb = self::lowMb();
        if ($lowMb === 0) {
            return $result;
        }
        $mem ??= ServerHealth::memoryAndLoad();
        $swap ??= ServerHealth::swapCounters();
        if ($mem === null) {
            return $result;   // not Linux / /proc unreadable: nothing to judge
        }

        $pdo = Database::getConnection();
        $before = self::state();
        $state = $before + ['streak' => 0, 'clear' => 0, 'alerting' => false, 'last_sent' => 0, 'prev' => null];

        // Swap rate since the last reading. Only trusted over a sensible gap,
        // so a missed run (or the first ever) never produces a huge average.
        $rate = null;
        $prev = $state['prev'];
        if ($swap !== null && is_array($prev) && isset($prev['at'], $prev['in'], $prev['out'])) {
            $dt = $now - (int)$prev['at'];
            if ($dt >= 300 && $dt <= 3 * 3600 && $swap['in'] >= $prev['in'] && $swap['out'] >= $prev['out']) {
                $rate = (($swap['in'] - $prev['in']) + ($swap['out'] - $prev['out'])) / $dt;
            }
        }
        $state['prev'] = $swap !== null ? ['at' => $now, 'in' => $swap['in'], 'out' => $swap['out']] : null;

        $availMb = $mem['mem_available'] / 1048576;
        $swapLimit = max(1, (int)(Config::get('alerts.swap_pages_per_sec') ?? self::DEFAULT_SWAP_PAGES_PER_SEC));
        $low = $availMb < $lowMb;
        $swapping = $rate !== null && $rate >= $swapLimit
            && ($availMb < self::SWAP_MEMORY_FACTOR * $lowMb || $rate >= self::SWAP_HEAVY_FACTOR * $swapLimit);
        $bad = $low || $swapping;

        $state['streak'] = $bad ? (int)$state['streak'] + 1 : 0;
        $state['clear'] = (!$bad && $availMb >= $lowMb + self::RECOVERY_MARGIN_MB) ? (int)$state['clear'] + 1 : 0;

        $reminder = max(0, (int)(Config::get('alerts.sync_reminder_hours') ?? SyncHealthAlerts::DEFAULT_REMINDER_HOURS)) * 3600;
        $desc = self::describe($mem, $rate);
        $sending = false;
        if ($state['streak'] >= self::STREAK) {
            $due = !$state['alerting'] || ($reminder > 0 && $now - (int)$state['last_sent'] >= $reminder);
            if ($due) {
                $why = $low && $swapping ? 'is low on memory and swapping'
                    : ($low ? 'is low on memory' : 'is swapping heavily');
                // Advice depends on which sign it is (2026-12-03). Swapping with
                // memory to spare is usually one job reading or writing a lot
                // while Linux parks idle memory to make room for disk cache -
                // not a reason to buy a bigger server.
                $advice = $low
                    ? ' Pages and syncs will slow down, and if memory runs out MySQL is the first thing Linux stops.'
                      . ' Check what is using it (ps -eo pid,rss,etime,cmd --sort=-rss | head). If it is the normal load'
                      . ' rather than one job, the next plan up (4 GB) is the fix, then raising innodb_buffer_pool_size.'
                    : ' Memory itself is not short, so this is most likely a job reading or writing a lot of data'
                      . ' (compare the times in sync_log) while Linux moves idle memory to swap to make room.'
                      . ' Pages may be slower while it lasts. If it recurs at the same times, make that job do less'
                      . ' or lower vm.swappiness - a bigger plan is only needed if available memory runs low too.';
                $result['problems'][] = ($state['alerting'] ? 'Still not fixed: the server ' : 'The server ') . $why . ' - ' . $desc
                    . $advice;
                $state['alerting'] = true;
                $state['last_sent'] = $now;
                $sending = true;
            }
        } elseif ($state['alerting'] && $state['clear'] >= self::STREAK) {
            $result['recoveries'][] = 'Back to normal: ' . $desc;
            $state['alerting'] = false;
            $state['last_sent'] = 0;
            $sending = true;
        }

        if ($dryRun) {
            return $result;
        }
        if ($sending) {
            $url = rtrim((string)(Config::get('app.base_url') ?? ''), '/') . '/admin/api_usage#server';
            $lines = array_merge($result['problems'], $result['recoveries']);
            $topic = $result['problems'] !== [] ? 'server memory' : 'server memory back to normal';
            $intro = $result['problems'] !== [] ? null : 'Server memory is back to normal:';
            $footer = "You get this because you are an admin. Sent when available memory stays under {$lowMb} MB, or the server keeps swapping, for about half an hour"
                . ($reminder > 0 ? ', every ' . intdiv($reminder, 3600) . ' hours while it lasts,' : '')
                . ' and once it recovers.';
            foreach (ApiBudgetAlerts::recipients() as $email => $name) {
                if (Mailer::sendAdminAlertEmail($email, $name, $topic, $lines, $url, 'Open API Usage', $intro, $footer)) {
                    $result['sent_to'][] = $email;
                }
            }
            if ($result['sent_to'] === []) {
                // Nobody got it: keep the counters, but not the "sent" part, so the next run tries again.
                $state['alerting'] = $before['alerting'] ?? false;
                $state['last_sent'] = $before['last_sent'] ?? 0;
            }
        }
        $pdo->prepare("
            INSERT INTO sync_state (sync_type, state_json) VALUES ('memory_alerts', :state) AS new
            ON DUPLICATE KEY UPDATE state_json = new.state_json
        ")->execute(['state' => json_encode($state)]);
        return $result;
    }

    /** Whether an alert is currently open - for the dashboard's Server card. */
    public static function isAlerting(): bool
    {
        return !empty(self::state()['alerting']);
    }

    /** @param array<string, mixed> $mem */
    public static function describe(array $mem, ?float $swapRate): string
    {
        return sprintf('%s available of %s, %s of swap in use%s.',
            ServerHealth::bytes((float)$mem['mem_available']), ServerHealth::bytes((float)$mem['mem_total']),
            ServerHealth::bytes((float)$mem['swap_used']),
            $swapRate !== null ? sprintf(', swapping %s pages/s', $swapRate >= 10 ? number_format($swapRate) : number_format($swapRate, 1)) : '');
    }

    /** @return array<string, mixed> */
    private static function state(): array
    {
        $stmt = Database::getConnection()->prepare("SELECT state_json FROM sync_state WHERE sync_type = 'memory_alerts'");
        $stmt->execute();
        $s = json_decode((string)$stmt->fetchColumn(), true);
        return is_array($s) ? $s : [];
    }
}
