<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * Finds groups of asset records that are probably the same machine - the
 * Possible duplicates page (public/duplicates.php) and the badge on an
 * asset's page. Report only: nothing here uninstalls, hides or changes any
 * count (decision 2026-12-03).
 *
 * WHY. A reinstalled agent, or a rebuilt machine, gets a new Qualys host id,
 * so one machine becomes two records. The old one stops reporting but keeps
 * its last findings - inflating asset and finding counts, and on CE+
 * Readiness (which keeps a not-reporting host's last status) it can make a
 * client look like it's failing because of a machine that no longer exists.
 *
 * EVIDENCE. Two records are linked when they share any of:
 *   hardware UUID  (assets.hardware_uuid)    - strong
 *   serial number  (assets.serial_number)    - strong
 *   MAC address    (asset_mac_addresses)     - medium
 *   hostname       (first label, any case)   - medium if a record has stopped
 *                                              reporting, else weak
 * Links are transitive: A-B by name and B-C by serial is one group A, B, C.
 *
 * Values that would link unrelated machines are ignored:
 *   - BIOS placeholders ("To Be Filled By O.E.M.", "Default string", all
 *     zeros, the 03000200-0400-0500-0006-000700080009 UUID many boards ship)
 *   - virtual, VPN and tunnel adapters' MACs (by interface name), and
 *     randomised / locally administered MACs (phones, Wi-Fi privacy, Docker,
 *     ZeroTier) - but a VM's own network card counts, as it's that VM's
 *   - generic hostnames (localhost, ubuntu, MacBook-Pro...)
 *   - any value shared by more than MAX_SHARED records in the set - a
 *     placeholder nobody listed, or a USB network adapter passed around.
 *
 * CONFIDENCE of a group: high with a shared UUID or serial, or with both a
 * shared MAC and a shared name; medium with a MAC, or a name where a record
 * has stopped reporting; low for a name alone with every record reporting
 * (two machines can share a name). "Stopped reporting" is StaleAgent's rule,
 * so it agrees with the Not reporting chips everywhere else.
 *
 * The caller supplies only the records the account may see (VulnerabilityRepository::
 * getDuplicateCandidateData()), so a group never reaches across tenants: a
 * record outside the account's tags isn't in the set to be matched with.
 */
final class DuplicateAssetFinder
{
    /** A value on more records than this is treated as a placeholder, not evidence. */
    public const MAX_SHARED = 5;

    private const CONFIDENCE_RANK = ['high' => 3, 'medium' => 2, 'low' => 1];

    /** Serial numbers BIOSes report when nobody set one; compared after upper-casing and collapsing spaces. */
    private const PLACEHOLDER_SERIALS = [
        'TO BE FILLED BY O.E.M.', 'DEFAULT STRING', 'SYSTEM SERIAL NUMBER', 'CHASSIS SERIAL NUMBER',
        'BASE BOARD SERIAL NUMBER', 'SERIAL NUMBER', 'SERIALNUMBER', 'SERIAL', 'NONE', 'N/A', 'NA', 'NULL',
        'NOT APPLICABLE', 'NOT SPECIFIED', 'NOT AVAILABLE', 'UNKNOWN', 'INVALID', 'OEM', 'O.E.M.',
        '0123456789', '123456789', '1234567890', '12345678', '123456',
    ];

    /** SMBIOS UUIDs shared by whole product lines; hex only, upper case. */
    private const PLACEHOLDER_UUIDS = ['03000200040005000006000700080009'];

    /** Default names that many unrelated machines keep. */
    private const GENERIC_HOSTNAMES = [
        'localhost', 'ubuntu', 'debian', 'kali', 'raspberrypi', 'centos', 'fedora', 'linux',
        'macbook', 'macbook-pro', 'macbook-air', 'imac', 'mac-mini', 'mac-pro', 'mac', 'desktop', 'laptop', 'pc',
    ];

    /**
     * Interfaces whose MAC says nothing about the machine: virtual switches
     * and host-side VM adapters, VPN/tunnel adapters, loopback, Bluetooth.
     * A VM guest's own card ("vmxnet3 Ethernet Adapter", "Microsoft Hyper-V
     * Network Adapter") doesn't match, deliberately.
     */
    private const IGNORED_INTERFACE_PATTERN = '/(vethernet|virtual|vmnet|vmware network adapter|virtualbox|vbox|virbr|docker|\bveth|^br-|bridge|tap-windows|\btap\d|\btun\d|tunnel|wireguard|\bwg\d|zerotier|tailscale|vpn|anyconnect|globalprotect|pangp|fortinet|forticlient|loopback|bluetooth|teredo|isatap|npcap|utun|awdl|llw)/i';

    /**
     * Groups of possible duplicates among $assets, most confident first.
     *
     * @param array<int, array<string, mixed>> $assets rows with id, hostname,
     *        serial_number, hardware_uuid, last_scan_date (UTC), plus any
     *        display columns, which are passed through
     * @param array<int, array<int, array{mac: string, interface: string}>> $macs
     *        asset id => its MAC addresses (12 upper-case hex digits)
     * @return array<int, array{
     *     key: string, asset_ids: int[], confidence: string, any_stale: bool,
     *     reasons: array<int, array{type: string, label: string, value: string}>,
     *     members: array<int, array<string, mixed>>
     * }>
     */
    public static function findGroups(array $assets, array $macs, ?\DateTimeImmutable $now = null): array
    {
        $byId = [];
        foreach ($assets as $a) {
            $byId[(int)$a['id']] = $a;
        }

        // type => normalised value => asset ids carrying it
        $keys = ['uuid' => [], 'serial' => [], 'mac' => [], 'hostname' => []];
        $display = [];
        foreach ($byId as $id => $a) {
            if (($v = self::normaliseUuid($a['hardware_uuid'] ?? null)) !== null) {
                $keys['uuid'][$v][$id] = true;
                $display['uuid'][$v] = trim((string)$a['hardware_uuid']);
            }
            if (($v = self::normaliseSerial($a['serial_number'] ?? null)) !== null) {
                $keys['serial'][$v][$id] = true;
                $display['serial'][$v] = trim((string)$a['serial_number']);
            }
            if (($v = self::normaliseHostname($a['hostname'] ?? null)) !== null) {
                $keys['hostname'][$v][$id] = true;
                $display['hostname'][$v] ??= explode('.', trim((string)$a['hostname']))[0];
            }
            foreach ($macs[$id] ?? [] as $m) {
                if (self::macCounts((string)$m['mac'], (string)($m['interface'] ?? ''))) {
                    $keys['mac'][$m['mac']][$id] = true;
                    $display['mac'][$m['mac']] = AgentInventoryRepository::formatMac((string)$m['mac']);
                }
            }
        }

        // Union-find over every shared value, remembering which values
        // linked which records.
        $parent = [];
        $find = static function (int $x) use (&$parent, &$find): int {
            if (!isset($parent[$x])) {
                $parent[$x] = $x;
            }
            return $parent[$x] === $x ? $x : ($parent[$x] = $find($parent[$x]));
        };
        $links = []; // [type, value, ids]
        foreach ($keys as $type => $values) {
            foreach ($values as $value => $ids) {
                $count = count($ids);
                if ($count < 2 || $count > self::MAX_SHARED) {
                    continue;
                }
                $ids = array_keys($ids);
                $root = $find($ids[0]);
                foreach (array_slice($ids, 1) as $other) {
                    $parent[$find($other)] = $root;
                }
                $links[] = [$type, (string)$value, $ids];
            }
        }

        $members = [];
        foreach (array_keys($parent) as $id) {
            $members[$find($id)][] = $id;
        }
        $reasonsByRoot = [];
        foreach ($links as [$type, $value, $ids]) {
            $reasonsByRoot[$find($ids[0])][] = [$type, $value];
        }

        $labels = ['uuid' => 'Same hardware UUID', 'serial' => 'Same serial number', 'mac' => 'Same MAC address', 'hostname' => 'Same hostname'];
        $groups = [];
        foreach ($members as $root => $ids) {
            sort($ids);
            $rows = [];
            $anyStale = false;
            foreach ($ids as $id) {
                $row = $byId[$id];
                $row['stale'] = StaleAgent::status($row['last_scan_date'] ?? null, $now);
                $anyStale = $anyStale || $row['stale'] !== null;
                $rows[] = $row;
            }
            // Most recently reporting first; never-reported last.
            usort($rows, static fn(array $x, array $y): int => [(string)($y['last_scan_date'] ?? ''), (int)$x['id']] <=> [(string)($x['last_scan_date'] ?? ''), (int)$y['id']]);

            $types = [];
            $reasons = [];
            foreach ($reasonsByRoot[$root] ?? [] as [$type, $value]) {
                $types[$type] = true;
                $reasons[] = ['type' => $type, 'label' => $labels[$type], 'value' => (string)($display[$type][$value] ?? $value)];
            }
            $typeOrder = array_flip(array_keys($labels));
            usort($reasons, static fn(array $x, array $y): int => [$typeOrder[$x['type']], $x['value']] <=> [$typeOrder[$y['type']], $y['value']]);

            if (isset($types['uuid']) || isset($types['serial']) || (isset($types['mac']) && isset($types['hostname']))) {
                $confidence = 'high';
            } elseif (isset($types['mac']) || $anyStale) {
                $confidence = 'medium';
            } else {
                $confidence = 'low';
            }

            $groups[] = [
                'key'        => 'dup-' . $ids[0],
                'asset_ids'  => $ids,
                'confidence' => $confidence,
                'any_stale'  => $anyStale,
                'reasons'    => $reasons,
                'members'    => $rows,
            ];
        }

        usort($groups, static fn(array $x, array $y): int => [
            self::CONFIDENCE_RANK[$y['confidence']], strtolower((string)($x['members'][0]['hostname'] ?? '')), $x['asset_ids'][0],
        ] <=> [
            self::CONFIDENCE_RANK[$x['confidence']], strtolower((string)($y['members'][0]['hostname'] ?? '')), $y['asset_ids'][0],
        ]);

        return $groups;
    }

    /** Column keys the duplicates table can sort its rows by (?sort=). */
    public const MEMBER_SORTS = ['hostname', 'status', 'ip', 'os', 'serial', 'user', 'first_found', 'last_report'];

    /**
     * Re-orders one group's rows by a column heading on the Possible
     * duplicates page. Sorts the raw values (UTC DATETIME strings, IPs
     * numerically), never the formatted text, so dates order correctly
     * whatever the display format. Empty values sort first ascending, last
     * descending (as MySQL does). Ties keep the default order: most recently
     * reporting first. An unknown key returns the rows unchanged.
     *
     * @param array<int, array<string, mixed>> $rows a group's members
     * @return array<int, array<string, mixed>>
     */
    public static function sortMembers(array $rows, string $key, string $dir): array
    {
        if (!in_array($key, self::MEMBER_SORTS, true)) {
            return $rows;
        }
        $value = static function (array $r) use ($key): array {
            $text = static fn(mixed $v): string => strtolower(trim((string)($v ?? '')));
            switch ($key) {
                case 'hostname':    return [$text($r['hostname'] ?? null)];
                case 'os':          return [$text($r['os'] ?? null)];
                case 'serial':      return [$text($r['serial_number'] ?? null)];
                case 'user':        return [$text($r['last_logged_on_user'] ?? null)];
                case 'first_found': return [(string)($r['qualys_first_found'] ?? '')];
                case 'last_report': return [(string)($r['last_scan_date'] ?? '')];
                case 'ip':
                    $ip = trim((string)($r['ip_address'] ?? ''));
                    $packed = $ip !== '' ? @inet_pton($ip) : false;
                    // IPv4 before IPv6, each in numeric order; unparseable last.
                    return $packed === false ? [$ip === '' ? 0 : 3, $ip] : [strlen($packed) === 4 ? 1 : 2, $packed];
                case 'status':
                    // Reporting, then stale by how long, then never reported.
                    $stale = $r['stale'] ?? null;
                    if ($stale === null) {
                        return [0, 0];
                    }
                    return $stale['days'] === null ? [2, 0] : [1, (int)$stale['days']];
            }
            return [];
        };
        $sign = $dir === 'desc' ? -1 : 1;
        $indexed = [];
        foreach (array_values($rows) as $i => $r) {
            $indexed[] = [$value($r), $i, $r];
        }
        usort($indexed, static fn(array $x, array $y): int => (($x[0] <=> $y[0]) * $sign) ?: ($x[1] <=> $y[1]));
        return array_column($indexed, 2);
    }

    /**
     * Every pair in a group, lower id first - what a "Not a duplicate"
     * dismissal records (DuplicateDismissalRepository).
     *
     * @param int[] $assetIds
     * @return array<int, array{0: int, 1: int}>
     */
    public static function pairs(array $assetIds): array
    {
        $ids = array_values(array_unique(array_map('intval', $assetIds)));
        sort($ids);
        $pairs = [];
        for ($i = 0, $n = count($ids); $i < $n; $i++) {
            for ($j = $i + 1; $j < $n; $j++) {
                $pairs[] = [$ids[$i], $ids[$j]];
            }
        }
        return $pairs;
    }

    /**
     * Whether an account has dismissed a whole group: every pair in it. A
     * record that joins later adds pairs nobody dismissed, so the group
     * comes back - new evidence deserves a look.
     *
     * @param int[] $assetIds
     * @param array<string, true> $dismissed "low-high" => true
     */
    public static function isDismissed(array $assetIds, array $dismissed): bool
    {
        foreach (self::pairs($assetIds) as [$low, $high]) {
            if (!isset($dismissed["{$low}-{$high}"])) {
                return false;
            }
        }
        return true;
    }

    public static function normaliseUuid(?string $raw): ?string
    {
        $hex = strtoupper((string)preg_replace('/[^0-9A-Fa-f]/', '', (string)$raw));
        if (strlen($hex) !== 32 || count(array_unique(str_split($hex))) === 1 || in_array($hex, self::PLACEHOLDER_UUIDS, true)) {
            return null;
        }
        return $hex;
    }

    public static function normaliseSerial(?string $raw): ?string
    {
        $v = strtoupper(trim((string)preg_replace('/\s+/', ' ', (string)$raw)));
        $alnum = (string)preg_replace('/[^0-9A-Z]/', '', $v);
        if (strlen($alnum) < 4 || count(array_unique(str_split($alnum))) === 1 || in_array($v, self::PLACEHOLDER_SERIALS, true)) {
            return null;
        }
        return $v;
    }

    /** First label, lower case: "DESKTOP-5J7C5UK.corp.local" and "desktop-5j7c5uk" match. */
    public static function normaliseHostname(?string $raw): ?string
    {
        $raw = trim((string)$raw);
        if ($raw === '' || filter_var($raw, FILTER_VALIDATE_IP) !== false) {
            return null;
        }
        $label = strtolower(explode('.', $raw)[0]);
        return $label === '' || in_array($label, self::GENERIC_HOSTNAMES, true) ? null : $label;
    }

    /** Whether a MAC (12 upper-case hex digits) identifies a machine. */
    public static function macCounts(string $mac, string $interface): bool
    {
        if (preg_match('/^[0-9A-F]{12}$/', $mac) !== 1 || $mac === '000000000000' || $mac === 'FFFFFFFFFFFF') {
            return false;
        }
        $firstOctet = hexdec(substr($mac, 0, 2));
        // Multicast bit, or locally administered (randomised / software-assigned).
        if (($firstOctet & 0x01) !== 0 || ($firstOctet & 0x02) !== 0) {
            return false;
        }
        return preg_match(self::IGNORED_INTERFACE_PATTERN, $interface) !== 1;
    }
}
