<?php
declare(strict_types=1);

namespace VulnDash\Lib;

/**
 * Stores one host's agent inventory - agent details, installed software,
 * local accounts, MAC addresses - as scripts/sync_agent_inventory.php receives it from
 * QualysApiClient::fetchAgentInventory(). Tables:
 * database/migrations/2026-11-29-add-agent-inventory.sql.
 *
 * Current state only: a host's software and accounts are replaced with what
 * Qualys reports now, in one transaction per host so a failure mid-host
 * leaves that host's previous inventory intact rather than half-replaced.
 * A section Qualys didn't send (NULL in the row, as opposed to an empty
 * list) is left as it was - the response being incomplete is not the same
 * as the host having no software.
 *
 * Each software name is stored once in software_titles and referenced by id:
 * at 10,000 hosts with hundreds to thousands of packages each,
 * asset_software runs to millions of rows, so keeping the row small is most
 * of what keeps the table (and its index, which MySQL wants in memory)
 * small. Ids are cached for the run, so a name common to many hosts costs
 * one query, not one per host.
 */
final class AgentInventoryWriter
{
    /** Rows per multi-row INSERT - keeps each statement well under max_allowed_packet. */
    private const INSERT_CHUNK = 500;

    private \PDO $pdo;

    /** @var array<string, int> software name => software_titles.id for this run */
    private array $titleIds = [];

    /** @var array<string, \PDOStatement> */
    private array $stmts;

    public function __construct(\PDO $pdo)
    {
        $this->pdo = $pdo;
        $this->stmts = [
            'assetId' => $pdo->prepare('SELECT id FROM assets WHERE qualys_host_id = :qualys_host_id'),
            // COALESCE so a missing agentInfo value never wipes a stored one,
            // the same rule HostSyncWriter applies to Qualys-sourced fields.
            //
            // hostname/dns_name take the agent's name only when it differs
            // from the stored one by case alone: the VM APIs lowercase DNS
            // names, and that's all this corrects. A name that differs
            // otherwise is left to the host syncs, which own these columns -
            // overwriting it would flip the name back and forth between the
            // nightly run and every host sync. A NULL agent name compares as
            // NULL, so the stored value is kept.
            //
            // The hostname is also tried against the first label of the
            // agent's names, FQDN first. On the live runs (2026-11-30) the
            // Host Asset record's dnsHostName was lowercase for most hosts -
            // seemingly overwritten from the VM data once a scan is processed
            // - while fqdn kept the machine's case ("DESKTOP-5J7C5UK"). An
            // all-lowercase candidate is passed as NULL (see candidate()): it
            // can't improve on the VM's name, and matching first it would put
            // the lowercase back.
            'agent' => $pdo->prepare('
                UPDATE assets SET
                    hostname               = CASE
                                                WHEN LOWER(hostname) = LOWER(:fqdn_label) THEN :fqdn_label_cased
                                                WHEN LOWER(hostname) = LOWER(:dns_hostname) THEN :dns_hostname_cased
                                                WHEN LOWER(hostname) = LOWER(:dns_hostname_label) THEN :dns_hostname_label_cased
                                                ELSE hostname
                                             END,
                    dns_name               = CASE WHEN LOWER(dns_name) = LOWER(:fqdn) THEN :fqdn_cased ELSE dns_name END,
                    agent_version          = COALESCE(:agent_version, agent_version),
                    agent_status           = COALESCE(:agent_status, agent_status),
                    agent_last_checked_in  = COALESCE(:agent_last_checked_in, agent_last_checked_in),
                    last_logged_on_user    = COALESCE(:last_logged_on_user, last_logged_on_user),
                    manufacturer           = COALESCE(:manufacturer, manufacturer),
                    model                  = COALESCE(:model, model),
                    cpu_name               = COALESCE(:cpu_name, cpu_name),
                    cpu_count              = COALESCE(:cpu_count, cpu_count),
                    total_memory_mb        = COALESCE(:total_memory_mb, total_memory_mb),
                    bios_description       = COALESCE(:bios_description, bios_description),
                    inventory_refreshed_at = :refreshed_at
                WHERE id = :asset_id
            '),
            // LAST_INSERT_ID(id) makes lastInsertId() return the existing row's
            // id on a duplicate, so one statement both finds and creates.
            'title' => $pdo->prepare('INSERT INTO software_titles (name) VALUES (:name) ON DUPLICATE KEY UPDATE id = LAST_INSERT_ID(id)'),
            'clearSoftware' => $pdo->prepare('DELETE FROM asset_software WHERE asset_id = :asset_id'),
            'clearAccounts' => $pdo->prepare('DELETE FROM asset_accounts WHERE asset_id = :asset_id'),
            'clearMacs' => $pdo->prepare('DELETE FROM asset_mac_addresses WHERE asset_id = :asset_id'),
        ];
    }

    /**
     * Stores one fetchAgentInventory() row. Returns how many software rows
     * were written, or null when the host isn't one this app stores (not
     * yet picked up by the host syncs, or outside them) - nothing is
     * written for it.
     *
     * @param array<string, mixed> $host
     */
    public function write(array $host): ?int
    {
        $this->stmts['assetId']->execute(['qualys_host_id' => (int)$host['qweb_host_id']]);
        $assetId = $this->stmts['assetId']->fetchColumn();
        $this->stmts['assetId']->closeCursor();
        if ($assetId === false) {
            return null;
        }
        $assetId = (int)$assetId;

        // Titles are resolved before the transaction: they're shared across
        // hosts, so one must exist whether or not this host's write commits.
        $softwareRows = null;
        if (is_array($host['software'] ?? null)) {
            $softwareRows = [];
            foreach ($host['software'] as $sw) {
                $name = mb_substr((string)$sw['name'], 0, 512);
                $version = mb_substr((string)($sw['version'] ?? ''), 0, 255);
                $softwareRows[] = [$this->titleId($name), $version];
            }
        }

        $this->pdo->beginTransaction();
        try {
            // Each named placeholder may appear only once (emulated prepares
            // are off), hence each name passed twice.
            $dnsHostname = self::candidate($host['dns_hostname'] ?? null);
            $fqdn = self::candidate($host['fqdn'] ?? null);
            $dnsHostnameLabel = self::candidate(self::firstLabel($dnsHostname));
            $fqdnLabel = self::candidate(self::firstLabel($fqdn));
            $this->stmts['agent']->execute([
                'dns_hostname'             => $dnsHostname,
                'dns_hostname_cased'       => $dnsHostname,
                'dns_hostname_label'       => $dnsHostnameLabel,
                'dns_hostname_label_cased' => $dnsHostnameLabel,
                'fqdn_label'               => $fqdnLabel,
                'fqdn_label_cased'         => $fqdnLabel,
                'fqdn'                     => $fqdn,
                'fqdn_cased'               => $fqdn,
                'agent_version'         => $host['agent_version'] ?? null,
                'agent_status'          => $host['agent_status'] ?? null,
                'agent_last_checked_in' => $host['agent_last_checked_in'] ?? null,
                'last_logged_on_user'   => $host['last_logged_on_user'] ?? null,
                'manufacturer'          => $host['manufacturer'] ?? null,
                'model'                 => $host['model'] ?? null,
                'cpu_name'              => $host['cpu_name'] ?? null,
                'cpu_count'             => $host['cpu_count'] ?? null,
                'total_memory_mb'       => $host['total_memory_mb'] ?? null,
                'bios_description'      => $host['bios_description'] ?? null,
                'refreshed_at'          => date('Y-m-d H:i:s'),
                'asset_id'              => $assetId,
            ]);

            if ($softwareRows !== null) {
                $this->stmts['clearSoftware']->execute(['asset_id' => $assetId]);
                // INSERT IGNORE: Qualys can list the same name and version twice
                // (e.g. per-architecture entries), which the primary key folds.
                foreach (array_chunk($softwareRows, self::INSERT_CHUNK) as $chunk) {
                    $params = [];
                    foreach ($chunk as [$titleId, $version]) {
                        array_push($params, $assetId, $titleId, $version);
                    }
                    $this->pdo->prepare('INSERT IGNORE INTO asset_software (asset_id, software_title_id, version) VALUES '
                        . implode(',', array_fill(0, count($chunk), '(?,?,?)')))->execute($params);
                }
            }

            if (is_array($host['accounts'] ?? null)) {
                $this->stmts['clearAccounts']->execute(['asset_id' => $assetId]);
                foreach (array_chunk($host['accounts'], self::INSERT_CHUNK) as $chunk) {
                    $params = [];
                    foreach ($chunk as $username) {
                        array_push($params, $assetId, mb_substr((string)$username, 0, 255));
                    }
                    $this->pdo->prepare('INSERT IGNORE INTO asset_accounts (asset_id, username) VALUES '
                        . implode(',', array_fill(0, count($chunk), '(?,?)')))->execute($params);
                }
            }

            // MAC addresses (2026-12-03) - for the Possible duplicates page.
            if (is_array($host['mac_addresses'] ?? null)) {
                $this->stmts['clearMacs']->execute(['asset_id' => $assetId]);
                foreach (array_chunk($host['mac_addresses'], self::INSERT_CHUNK) as $chunk) {
                    $params = [];
                    foreach ($chunk as $m) {
                        array_push($params, $assetId, (string)$m['mac'], mb_substr((string)($m['interface'] ?? ''), 0, 255));
                    }
                    $this->pdo->prepare('INSERT IGNORE INTO asset_mac_addresses (asset_id, mac, interface_name) VALUES '
                        . implode(',', array_fill(0, count($chunk), '(?,?,?)')))->execute($params);
                }
            }

            $this->pdo->commit();
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }

        return $softwareRows !== null ? count($softwareRows) : 0;
    }

    /**
     * A name worth correcting case from: NULL when it's all lowercase, as the
     * VM APIs already give that, and a lowercase match would undo a
     * correction made from another of the agent's names.
     */
    private static function candidate(?string $name): ?string
    {
        return $name !== null && mb_strtolower($name) !== $name ? $name : null;
    }

    /** "DESKTOP-BFH2TPA" from "DESKTOP-BFH2TPA.Numbermill.local"; NULL for NULL or no label. */
    private static function firstLabel(?string $name): ?string
    {
        if ($name === null) {
            return null;
        }
        $label = strstr($name, '.', true);
        $label = $label === false ? $name : $label;
        return $label !== '' ? $label : null;
    }

    /**
     * Deletes software titles no host references any more, returning how
     * many. Run once at the end of a sync, not per host.
     */
    public function pruneOrphanTitles(): int
    {
        $this->titleIds = [];
        return (int)$this->pdo->exec('
            DELETE st FROM software_titles st
            LEFT JOIN asset_software s ON s.software_title_id = st.id
            WHERE s.asset_id IS NULL
        ');
    }

    private function titleId(string $name): int
    {
        if (!isset($this->titleIds[$name])) {
            $this->stmts['title']->execute(['name' => $name]);
            $this->titleIds[$name] = (int)$this->pdo->lastInsertId();
        }
        return $this->titleIds[$name];
    }
}
