<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * "Not a duplicate" on the Possible duplicates page - per account, like
 * hiding a finding (decision 2026-12-03): it changes only what the account
 * that pressed it sees. Stored per pair of assets
 * (asset_duplicate_dismissals, lower id first); see
 * DuplicateAssetFinder::isDismissed() for why a group returns when a new
 * record joins it.
 */
final class DuplicateDismissalRepository
{
    /** @return array<string, true> "low-high" => true for every pair this account has dismissed */
    public static function dismissedPairs(int $userId): array
    {
        $stmt = Database::getConnection()->prepare('SELECT asset_id_low, asset_id_high FROM asset_duplicate_dismissals WHERE user_id = :user_id');
        $stmt->execute(['user_id' => $userId]);
        $out = [];
        foreach ($stmt->fetchAll(\PDO::FETCH_NUM) as [$low, $high]) {
            $out["{$low}-{$high}"] = true;
        }
        return $out;
    }

    /**
     * Dismisses (or, with $restore, un-dismisses) every pair among $assetIds
     * for one account. $assetIds comes from a form post, so it's first cut
     * down to assets the account may see; fewer than two left means nothing
     * to do. Returns the number of assets acted on.
     *
     * @param int[] $assetIds
     * @param int[] $tagIds
     */
    public static function setDismissed(int $userId, array $assetIds, array $tagIds, bool $isAdmin, bool $restore = false): int
    {
        $ids = array_map(static fn(array $r): int => (int)$r['id'], VulnerabilityRepository::getScopedAssetsByIds($assetIds, $tagIds, $isAdmin));
        if (count($ids) < 2) {
            return 0;
        }

        $pdo = Database::getConnection();
        $stmt = $restore
            ? $pdo->prepare('DELETE FROM asset_duplicate_dismissals WHERE user_id = :user_id AND asset_id_low = :low AND asset_id_high = :high')
            : $pdo->prepare('INSERT IGNORE INTO asset_duplicate_dismissals (user_id, asset_id_low, asset_id_high) VALUES (:user_id, :low, :high)');
        $pdo->beginTransaction();
        try {
            foreach (DuplicateAssetFinder::pairs($ids) as [$low, $high]) {
                $stmt->execute(['user_id' => $userId, 'low' => $low, 'high' => $high]);
            }
            $pdo->commit();
        } catch (\Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        return count($ids);
    }

    /**
     * The groups an account sees, split into still-open and dismissed - one
     * read for the page, the Assets page link and the asset badge.
     *
     * @param int[] $tagIds
     * @param array{id: int, hostname: ?string, serial_number: ?string, hardware_uuid: ?string}|null $near
     * @return array{open: array<int, array<string, mixed>>, dismissed: array<int, array<string, mixed>>}
     */
    public static function groupsFor(int $userId, array $tagIds, bool $isAdmin, ?int $viewTagId, ?array $near = null): array
    {
        $data = VulnerabilityRepository::getDuplicateCandidateData($tagIds, $isAdmin, $viewTagId, $near);
        $dismissed = self::dismissedPairs($userId);
        $out = ['open' => [], 'dismissed' => []];
        foreach (DuplicateAssetFinder::findGroups($data['assets'], $data['macs']) as $group) {
            if ($near !== null && !in_array((int)$near['id'], $group['asset_ids'], true)) {
                continue;
            }
            $out[DuplicateAssetFinder::isDismissed($group['asset_ids'], $dismissed) ? 'dismissed' : 'open'][] = $group;
        }
        return $out;
    }
}
