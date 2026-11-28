#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Creates or updates one Healthchecks.io check for every www-data cron job
 * that runs through scripts/cron-run (2026-11-28), with that job's own
 * schedule - see src/Lib/HealthchecksSetup.php. cron-run creates a check on
 * its first ping anyway, but with Healthchecks.io's defaults (expected daily,
 * one hour's grace), which would leave a half-hourly job unwatched for a day.
 *
 * Safe to re-run whenever the crontab changes: each check is matched on its
 * slug and updated in place. Checks for jobs no longer in the crontab are left
 * alone - delete them in the Healthchecks.io UI.
 *
 * Needs the project's read-write API key (Healthchecks.io > project Settings >
 * API Access) - not the ping key, which only sends pings. It's taken from
 * HC_API_KEY, not an option, so it doesn't show in the process list; read it
 * with `read -s` (README "Monitoring from outside") to keep it out of shell
 * history too. It is used for this run only and never stored.
 *
 * Usage (as www-data, so `crontab -l` reads the right crontab):
 *   sudo -u www-data env HC_API_KEY="$HC_API_KEY" php scripts/setup_healthchecks.php            # dry run
 *   sudo -u www-data env HC_API_KEY="$HC_API_KEY" php scripts/setup_healthchecks.php --confirm  # create/update the checks
 *   ... --crontab=/path/to/file    read the jobs from a file instead of `crontab -l`
 *
 * HC_API_URL overrides https://healthchecks.io/api/v3/checks/ (a self-hosted
 * Healthchecks, or the test suite's fake server).
 */

require_once __DIR__ . '/../src/bootstrap.php';

use VulnDash\Lib\HealthchecksSetup;

$opts = getopt('', ['confirm', 'crontab:']);
$confirm = isset($opts['confirm']);

if (isset($opts['crontab'])) {
    $crontab = @file_get_contents((string)$opts['crontab']);
    if ($crontab === false) {
        fwrite(STDERR, "Cannot read {$opts['crontab']}.\n");
        exit(1);
    }
} else {
    $crontab = (string)shell_exec('crontab -l 2>/dev/null');
}

$parsed = HealthchecksSetup::parseCrontab($crontab);
foreach ($parsed['warnings'] as $w) {
    fwrite(STDERR, "WARNING: {$w}\n");
}
if ($parsed['checks'] === []) {
    fwrite(STDERR, "No cron-run lines found in the crontab - see README \"Cron jobs\" for how each line should look.\n");
    exit(1);
}

$apiKey = (string)(getenv('HC_API_KEY') ?: '');
if ($confirm && $apiKey === '') {
    fwrite(STDERR, "Set HC_API_KEY to the project's read-write API key (Healthchecks.io > Settings > API Access).\n");
    exit(1);
}
$apiUrl = (string)(getenv('HC_API_URL') ?: 'https://healthchecks.io/api/v3/checks/');

$failed = 0;
foreach ($parsed['checks'] as $check) {
    $body = HealthchecksSetup::payload($check);
    $summary = sprintf('%-28s %-34s grace %dm', $check['slug'], $check['schedule'] . ' ' . HealthchecksSetup::TIMEZONE, intdiv($body['grace'], 60));
    if (!$confirm) {
        fwrite(STDOUT, "  WOULD SET  {$summary}\n");
        continue;
    }

    $ch = curl_init($apiUrl);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_HTTPHEADER     => ['X-Api-Key: ' . $apiKey, 'Content-Type: application/json'],
        CURLOPT_POSTFIELDS     => json_encode($body, JSON_UNESCAPED_SLASHES),
        CURLOPT_TIMEOUT        => 20,
    ]);
    $response = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err = curl_error($ch);
    curl_close($ch);

    if ($code === 201 || $code === 200) {
        fwrite(STDOUT, '  ' . ($code === 201 ? 'CREATED' : 'UPDATED') . "    {$summary}\n");
    } else {
        $failed++;
        $detail = $response === false ? $err : trim((string)$response);
        fwrite(STDERR, "  FAILED     {$check['slug']}: HTTP {$code} {$detail}\n");
    }
}

fwrite(STDOUT, $confirm
    ? sprintf("%d check(s) set up%s.\n", count($parsed['checks']) - $failed, $failed > 0 ? ", {$failed} failed" : '')
    : sprintf("Dry run: %d check(s). Re-run with --confirm to create/update them.\n", count($parsed['checks'])));
exit($failed > 0 ? 1 : 0);
