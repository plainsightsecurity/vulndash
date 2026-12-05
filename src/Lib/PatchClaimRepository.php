<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * "Mark as patched" (decision 2026-12-05) - findings someone says they've
 * fixed, waiting for Qualys to confirm. Table: patch_claims, see
 * database/migrations/2026-12-05-add-patch-claims.sql.
 *
 * WHY. On this agent-only platform a fix only shows once the agent scans
 * again and the detection sync sees the QID gone (HostSyncWriter deletes the
 * detection). Until then a client who has patched sees no change. A mark
 * records "I've done this", and the asset page's "Verify fixes" button asks
 * for one on-demand scan of the host (ScanRequestRepository) - one scan per
 * host, never per finding: an agent scan checks everything on the host, so
 * one covers every mark there. Verifying is manual only; agents scan on their
 * own schedule anyway, so an unverified mark still resolves (decision
 * 2026-12-05).
 *
 * SHARED, not personal (decision 2026-12-05): a mark is a fact about the
 * host, so everyone who can see the host sees it, with who marked it and
 * when. Anyone who can see a finding may mark or clear it - access goes
 * through VulnerabilityRepository::getScopedDetectionsByIds(), the same tag
 * scope as every read.
 *
 * STATES, worked out on read rather than stored:
 *   - awaiting verification: the agent hasn't reported the finding since it
 *     was marked (hd.last_found at or before marked_at, both UTC);
 *   - still detected: the agent has scanned since and still found it. Often
 *     means the host needs a restart. Marking again resets the clock.
 *   - fixed: the detection is deleted by the sync and the mark goes with it
 *     (ON DELETE CASCADE) - it then shows as resolved like any other fix.
 *
 * Marks don't change any count: a marked finding is still open until Qualys
 * says otherwise.
 */
final class PatchClaimRepository
{
    public const AWAITING = 'awaiting';
    public const STILL_DETECTED = 'still_detected';

    /**
     * SQL condition, over a patch_claims alias and host_detections hd, that's
     * true when the agent has reported the finding since it was marked. A
     * literal, so it can appear more than once in one native prepare.
     */
    public static function stillDetectedSql(string $alias = 'pc'): string
    {
        return "(hd.last_found IS NOT NULL AND hd.last_found > {$alias}.marked_at)";
    }

    /**
     * Mark the given detections as patched, or mark them again (which resets
     * the clock on a "still detected" one). Ids outside the caller's scope,
     * or no longer open, are counted and skipped.
     *
     * @param int[] $detectionIds
     * @param int[] $tagIds
     * @return array{marked:int, not_permitted:int, hostnames:string[], asset_ids:int[]}
     */
    public static function mark(array $detectionIds, int $userId, array $tagIds, bool $isAdmin): array
    {
        [$rows, $notPermitted] = self::resolve($detectionIds, $tagIds, $isAdmin);
        $result = ['marked' => 0, 'not_permitted' => $notPermitted, 'hostnames' => [], 'asset_ids' => []];
        if ($rows === []) {
            return $result;
        }

        $stmt = Database::getConnection()->prepare(
            'INSERT INTO patch_claims (detection_id, asset_id, marked_by, marked_at)
             VALUES (:detection_id, :asset_id, :marked_by, UTC_TIMESTAMP())
             ON DUPLICATE KEY UPDATE marked_by = VALUES(marked_by), marked_at = VALUES(marked_at)'
        );
        foreach ($rows as $row) {
            $stmt->execute([
                'detection_id' => (int)$row['id'],
                'asset_id'     => (int)$row['asset_id'],
                'marked_by'    => $userId > 0 ? $userId : null,
            ]);
            $result['marked']++;
            $result['asset_ids'][(int)$row['asset_id']] = (int)$row['asset_id'];
            $result['hostnames'][(int)$row['asset_id']] = (string)($row['hostname'] ?: $row['ip_address'] ?: ('asset ' . $row['asset_id']));
        }
        $result['asset_ids'] = array_values($result['asset_ids']);
        $result['hostnames'] = array_values($result['hostnames']);
        return $result;
    }

    /**
     * Remove the mark from the given detections (someone marked the wrong
     * one, or it wasn't patched after all).
     *
     * @param int[] $detectionIds
     * @param int[] $tagIds
     * @return array{cleared:int, not_permitted:int}
     */
    public static function clear(array $detectionIds, array $tagIds, bool $isAdmin): array
    {
        [$rows, $notPermitted] = self::resolve($detectionIds, $tagIds, $isAdmin);
        $result = ['cleared' => 0, 'not_permitted' => $notPermitted];
        if ($rows === []) {
            return $result;
        }
        $ids = array_map(static fn (array $r): int => (int)$r['id'], $rows);
        $stmt = Database::getConnection()->prepare(
            'DELETE FROM patch_claims WHERE detection_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')'
        );
        $stmt->execute($ids);
        $result['cleared'] = $stmt->rowCount();
        return $result;
    }

    /**
     * The mark on each of these detections, for rendering a list or detail
     * page. Only call with ids the caller has already read through its own
     * scope - this doesn't check it. Detections with no mark are absent.
     *
     * @param int[] $detectionIds
     * @return array<int, array{state:string, marked_at:string, marked_by:?string}> keyed by detection id;
     *         marked_at is UTC (show with Helpers::displayQualysDateTime())
     */
    public static function statesFor(array $detectionIds): array
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $detectionIds), static fn ($v) => $v > 0)));
        if ($ids === []) {
            return [];
        }
        $stmt = Database::getConnection()->prepare(
            'SELECT pc.detection_id, pc.marked_at, u.username,
                    CASE WHEN ' . self::stillDetectedSql() . ' THEN 1 ELSE 0 END AS still_detected
             FROM patch_claims pc
             JOIN host_detections hd ON hd.id = pc.detection_id
             LEFT JOIN users u ON u.id = pc.marked_by
             WHERE pc.detection_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')'
        );
        $stmt->execute($ids);

        $out = [];
        foreach ($stmt->fetchAll() as $row) {
            $out[(int)$row['detection_id']] = [
                'state'     => (int)$row['still_detected'] === 1 ? self::STILL_DETECTED : self::AWAITING,
                'marked_at' => (string)$row['marked_at'],
                'marked_by' => $row['username'] !== null ? (string)$row['username'] : null,
            ];
        }
        return $out;
    }

    /** Badge text for a state. */
    public static function label(string $state): string
    {
        return $state === self::STILL_DETECTED ? 'Still detected after patching' : 'Patched · awaiting verification';
    }

    /** Tooltip for a state, with who marked it and when. */
    public static function tooltip(array $claim): string
    {
        $who = ($claim['marked_by'] !== null ? 'by ' . $claim['marked_by'] . ' ' : '')
            . 'on ' . Helpers::displayQualysDateTime($claim['marked_at'], 'd/m/Y H:i');
        return $claim['state'] === self::STILL_DETECTED
            ? 'Marked as patched ' . $who . ', but the agent has scanned since and still finds it. The host may need a restart - then mark it again.'
            : 'Marked as patched ' . $who . '. It clears when the agent next scans and Qualys no longer finds it.';
    }

    /**
     * The open, in-scope detections among $detectionIds, and how many of the
     * requested ids weren't.
     *
     * @param int[] $detectionIds
     * @param int[] $tagIds
     * @return array{0: array<int, array<string, mixed>>, 1: int}
     */
    private static function resolve(array $detectionIds, array $tagIds, bool $isAdmin): array
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $detectionIds), static fn ($v) => $v > 0)));
        if ($ids === []) {
            return [[], 0];
        }
        $rows = VulnerabilityRepository::getScopedDetectionsByIds($ids, $tagIds, $isAdmin);
        return [$rows, count($ids) - count($rows)];
    }
}
