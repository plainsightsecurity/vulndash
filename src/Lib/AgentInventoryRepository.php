<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * Reads the agent inventory (scripts/sync_agent_inventory.php) for the
 * Software and Accounts tabs of an asset's page. No tag scoping here: every
 * caller has already passed the asset through
 * VulnerabilityRepository::getAssetDetail(), which is the security boundary
 * for whether this account may see the asset at all - same as the findings
 * list on that page.
 */
final class AgentInventoryRepository
{
    /** Sort keys the Software tab offers => ORDER BY, name always the tiebreak. */
    private const SOFTWARE_SORTS = [
        'name'    => 'st.name %s, s.version ASC',
        'version' => 's.version %s, st.name ASC',
    ];

    /** @return array{software: int, accounts: int} entry counts for the tab labels */
    public static function counts(int $assetId): array
    {
        $pdo = Database::getConnection();
        $software = $pdo->prepare('SELECT COUNT(*) FROM asset_software WHERE asset_id = :asset_id');
        $software->execute(['asset_id' => $assetId]);
        $accounts = $pdo->prepare('SELECT COUNT(*) FROM asset_accounts WHERE asset_id = :asset_id');
        $accounts->execute(['asset_id' => $assetId]);
        return ['software' => (int)$software->fetchColumn(), 'accounts' => (int)$accounts->fetchColumn()];
    }

    /**
     * One page of an asset's software, optionally filtered to names or
     * versions containing $search.
     *
     * @return array{rows: array<int, array{name: string, version: string}>, total: int}
     */
    public static function software(int $assetId, ?string $search, string $sort, string $dir, int $page, int $perPage): array
    {
        $pdo = Database::getConnection();
        $where = 's.asset_id = :asset_id';
        $params = ['asset_id' => $assetId];
        if ($search !== null && $search !== '') {
            // Wildcards escaped with MySQL's default LIKE escape (backslash),
            // as UserRepository's user search does.
            $where .= ' AND (st.name LIKE :q1 OR s.version LIKE :q2)';
            $like = '%' . addcslashes($search, '%_\\') . '%';
            $params['q1'] = $like;
            $params['q2'] = $like;
        }

        $count = $pdo->prepare("SELECT COUNT(*) FROM asset_software s JOIN software_titles st ON st.id = s.software_title_id WHERE {$where}");
        $count->execute($params);
        $total = (int)$count->fetchColumn();

        $order = sprintf(self::SOFTWARE_SORTS[$sort] ?? self::SOFTWARE_SORTS['name'], $dir === 'desc' ? 'DESC' : 'ASC');
        $offset = max(0, ($page - 1) * $perPage);
        $stmt = $pdo->prepare("
            SELECT st.name, s.version
            FROM asset_software s
            JOIN software_titles st ON st.id = s.software_title_id
            WHERE {$where}
            ORDER BY {$order}
            LIMIT " . (int)$perPage . ' OFFSET ' . (int)$offset);
        $stmt->execute($params);

        return ['rows' => $stmt->fetchAll(\PDO::FETCH_ASSOC), 'total' => $total];
    }

    /** @return string[] an asset's local account usernames, A-Z */
    public static function accounts(int $assetId): array
    {
        $stmt = Database::getConnection()->prepare('SELECT username FROM asset_accounts WHERE asset_id = :asset_id ORDER BY username');
        $stmt->execute(['asset_id' => $assetId]);
        return $stmt->fetchAll(\PDO::FETCH_COLUMN);
    }

    /**
     * An asset's MAC addresses, as the nightly inventory stored them
     * (2026-12-03), in display form, with the interface name Qualys gave.
     *
     * @return array<int, array{mac: string, interface: string}>
     */
    public static function macAddresses(int $assetId): array
    {
        $stmt = Database::getConnection()->prepare('SELECT mac, interface_name FROM asset_mac_addresses WHERE asset_id = :asset_id ORDER BY interface_name, mac');
        $stmt->execute(['asset_id' => $assetId]);
        return array_map(
            static fn(array $r): array => ['mac' => self::formatMac((string)$r['mac']), 'interface' => (string)$r['interface_name']],
            $stmt->fetchAll(\PDO::FETCH_ASSOC)
        );
    }

    /** "001A2B3C4D5E" -> "00:1A:2B:3C:4D:5E". */
    public static function formatMac(string $mac): string
    {
        return implode(':', str_split($mac, 2));
    }

    /** "STATUS_ACTIVE" -> "Active": Qualys's agent status codes, readable. */
    public static function agentStatusLabel(?string $status): string
    {
        if ($status === null || $status === '') {
            return '—';
        }
        return ucfirst(strtolower(str_replace('_', ' ', (string)preg_replace('/^STATUS_/', '', $status))));
    }
}
