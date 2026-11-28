<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * Turns the www-data crontab into Healthchecks.io checks (2026-11-28) - used
 * by scripts/setup_healthchecks.php. Every crontab line that runs through
 * scripts/cron-run becomes one check whose slug is cron-run's first argument
 * and whose schedule is the line's own five cron fields, in Europe/London to
 * match cron on this server. So the crontab stays the only place a schedule
 * is written down; re-run the setup after changing it.
 *
 * Each check is linked to every integration in the project ('channels'), so
 * whatever alerting is set up there (email, etc.) covers all of them.
 *
 * Grace is how long after the expected time (or after /start, for a run that
 * never finishes) Healthchecks.io waits before alerting. One hour suits most
 * jobs; the KnowledgeBase sync gets longer because a large incremental run
 * can legitimately take hours. Adjust in the Healthchecks.io UI if needed -
 * but re-running the setup puts these values back.
 */
final class HealthchecksSetup
{
    public const DEFAULT_GRACE_SECONDS = 3600;
    public const GRACE_SECONDS = ['kb-sync' => 4 * 3600];
    public const TIMEZONE = 'Europe/London';

    /**
     * @return array{checks: array<int, array{slug: string, schedule: string, command: string}>, warnings: string[]}
     */
    public static function parseCrontab(string $crontab): array
    {
        $checks = [];
        $warnings = [];
        foreach (preg_split('/\R/', $crontab) as $n => $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || !preg_match('#(^|\s)\S*/?cron-run\s#', $line)) {
                continue;
            }
            if (!preg_match('#^((?:\S+\s+){4}\S+)\s+\S*cron-run\s+(\S+)\s+(.+)$#', $line, $m)) {
                $warnings[] = 'Line ' . ($n + 1) . ': not a five-field schedule followed by cron-run <slug> <command> - skipped: ' . $line;
                continue;
            }
            [$schedule, $slug, $command] = [preg_replace('/\s+/', ' ', $m[1]), $m[2], trim($m[3])];
            if (!preg_match('/^[a-z0-9_-]+$/', $slug)) {
                $warnings[] = "Line " . ($n + 1) . ": slug '{$slug}' may only use a-z, 0-9, - and _ - skipped.";
                continue;
            }
            if (isset($checks[$slug])) {
                $warnings[] = "Line " . ($n + 1) . ": slug '{$slug}' is used twice - only the first line is set up.";
                continue;
            }
            // The log redirect is noise in a check description.
            $command = trim((string)preg_replace('#\s*(>>?|2>&1).*$#', '', $command));
            $checks[$slug] = ['slug' => $slug, 'schedule' => $schedule, 'command' => $command];
        }
        return ['checks' => array_values($checks), 'warnings' => $warnings];
    }

    /**
     * The POST /api/v3/checks/ body for one check. unique: ["slug"] makes it
     * an upsert: a check with this slug (including one cron-run created on
     * its first ping) is updated, otherwise a new one is created.
     *
     * @param array{slug: string, schedule: string, command: string} $check
     * @return array<string, mixed>
     */
    public static function payload(array $check): array
    {
        return [
            'name'     => $check['slug'],
            'slug'     => $check['slug'],
            'schedule' => $check['schedule'],
            'tz'       => self::TIMEZONE,
            'grace'    => self::GRACE_SECONDS[$check['slug']] ?? self::DEFAULT_GRACE_SECONDS,
            'desc'     => 'VulnDash cron job (www-data): ' . $check['command'],
            'tags'     => 'vulndash',
            // Every integration in the project (your email, etc.). The API
            // assigns none by default, so without this a check made here
            // would go down without telling anyone.
            'channels' => '*',
            'unique'   => ['slug'],
        ];
    }
}
