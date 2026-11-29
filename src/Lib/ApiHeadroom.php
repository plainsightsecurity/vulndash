<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * Qualys API headroom at a glance (2026-11-29), for the "Qualys API" card in
 * the dashboard's status panel: the tightest allowance across the Host
 * Detection, Host List and KnowledgeBase endpoints on every API version, and
 * how often the host sync is running. Qualys limits each endpoint on each
 * version separately (25 a day each), so the one closest to running out is
 * the one that matters. Makes no Qualys calls - every call already records
 * Qualys's own "calls left" figure (qualys_api_call_log), read the same way
 * as the API Usage page (ApiCallLogRepository::getVersionSummary()).
 *
 * Only figures Qualys reported in the last 24 hours count: its window rolls,
 * so an older "left" figure understates what's available now.
 *
 * Card states: failed at 0 left; warning at or below
 * alerts.api_budget_low_threshold (default 5, the same line the budget alert
 * emails use); healthy above it; never if nothing's been recorded yet.
 */
final class ApiHeadroom
{
    private const ENDPOINTS = [
        '/fo/asset/host/vm/detection/' => 'Host Detection',
        '/fo/asset/host/'              => 'Host List',
        '/fo/knowledge_base/vuln/'     => 'KnowledgeBase',
    ];

    /**
     * @return array{state: string, endpoint: ?string, version: ?string, remaining: ?int, limit: ?int,
     *               reported_at: ?string, sync_interval: ?int, sync_auto: bool}
     */
    public static function summary(): array
    {
        $lowest = null;
        $cutoff = time() - 86400;
        foreach (ApiCallLogRepository::getVersionSummary(24) as $row) {
            if ($row['api_version'] === null || $row['api_version'] === 'QPS' || !isset(self::ENDPOINTS[$row['endpoint']])
                || $row['remaining'] === null || $row['reported_at'] === null || strtotime((string)$row['reported_at']) < $cutoff) {
                continue;
            }
            if ($lowest === null || $row['remaining'] < $lowest['remaining']) {
                $lowest = $row;
            }
        }

        $interval = null;
        $auto = false;
        try {
            $auto = ApiBudget::autoEnabled();
            $in = ApiBudget::currentInputs();
            $interval = $auto
                ? (int)(ApiBudget::autoState()['interval'] ?? ApiBudget::chooseInterval($in)['interval'])
                : (int)$in['cron_minutes'];
        } catch (\Throwable) {
            // The forecast is a nice-to-have on this card; the figures above aren't.
        }

        $threshold = (int)(Config::get('alerts.api_budget_low_threshold') ?? ApiBudgetAlerts::DEFAULT_LOW_THRESHOLD);
        $state = 'never';
        if ($lowest !== null) {
            $state = $lowest['remaining'] <= 0 ? 'failed' : ($lowest['remaining'] <= $threshold ? 'warning' : 'healthy');
        }
        return [
            'state'         => $state,
            'endpoint'      => $lowest !== null ? self::ENDPOINTS[$lowest['endpoint']] : null,
            'version'       => $lowest['api_version'] ?? null,
            'remaining'     => $lowest !== null ? (int)$lowest['remaining'] : null,
            'limit'         => $lowest['limit'] ?? null,
            'reported_at'   => $lowest['reported_at'] ?? null,
            'sync_interval' => $interval,
            'sync_auto'     => $auto,
        ];
    }
}
