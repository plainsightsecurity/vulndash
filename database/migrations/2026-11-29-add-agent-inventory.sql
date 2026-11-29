-- ---------------------------------------------------------------------------
-- 2026-11-29: agent inventory - agent details, installed software and local
-- accounts per asset
--
-- Collected nightly by scripts/sync_agent_inventory.php from Qualys's Host
-- Asset search (POST /qps/rest/2.0/search/am/hostasset, restricted with
-- ?fields= to just these values). That's the QPS API, which the licence's
-- 25-calls-per-endpoint-per-day limit doesn't cover (a one-off probe made 30
-- calls in a row on 2026-11-29 and none were refused), at 100 hosts per call. Shown
-- on the Agent, Software and Accounts tabs of an asset's page
-- (public/vulnerabilities.php?asset_id=).
--
-- Current state only, no history: each run replaces a host's software and
-- accounts with what Qualys reports now. inventory_refreshed_at says when
-- that last happened, so a host the run didn't reach shows its data as old
-- rather than passing it off as current.
--
--   assets.agent_version / agent_status   Qualys agentInfo.agentVersion / .status
--   assets.agent_last_checked_in          agentInfo.lastCheckedIn - stored in UTC
--                                         like every other Qualys-sourced date
--   assets.inventory_refreshed_at         when this app last stored the host's
--                                         inventory (Europe/London, like
--                                         everything the app stamps itself)
--
--   software_titles   each distinct software name once. At 10,000 hosts with
--                     ~200-2,000 packages each, asset_software runs to millions
--                     of rows, so it holds a small id rather than repeating the
--                     name. Orphaned titles are pruned at the end of each run.
--   asset_software    one row per package per host. Keyed (asset, title,
--                     version): the same package can be installed at two
--                     versions. Indexed by title for "which hosts run X".
--   asset_accounts    local account usernames per host.
--
-- Both per-host tables cascade on asset delete, like host_detections.
--
-- sync_log.sync_type gains 'agent_inventory' so the run shows on the status
-- panel and in the sync-health alerts like the other jobs.
--
-- Idempotent: every change is checked against information_schema first.
-- Uses information_schema + PREPARE rather than ADD COLUMN IF NOT EXISTS,
-- which is MariaDB-only.
-- ---------------------------------------------------------------------------

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'agent_version'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets
        ADD COLUMN agent_version VARCHAR(64) NULL DEFAULT NULL AFTER hardware_uuid,
        ADD COLUMN agent_status VARCHAR(64) NULL DEFAULT NULL AFTER agent_version,
        ADD COLUMN agent_last_checked_in DATETIME NULL DEFAULT NULL AFTER agent_status,
        ADD COLUMN inventory_refreshed_at DATETIME NULL DEFAULT NULL AFTER agent_last_checked_in',
    'SELECT ''assets agent/inventory columns already exist - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

CREATE TABLE IF NOT EXISTS software_titles (
    id   INT UNSIGNED NOT NULL AUTO_INCREMENT,
    name VARCHAR(512) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_software_titles_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS asset_software (
    asset_id          INT UNSIGNED NOT NULL,
    software_title_id INT UNSIGNED NOT NULL,
    version           VARCHAR(255) NOT NULL DEFAULT '',
    PRIMARY KEY (asset_id, software_title_id, version),
    KEY idx_asset_software_title (software_title_id),
    CONSTRAINT fk_asset_software_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT fk_asset_software_title FOREIGN KEY (software_title_id) REFERENCES software_titles (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS asset_accounts (
    asset_id INT UNSIGNED NOT NULL,
    username VARCHAR(255) NOT NULL,
    PRIMARY KEY (asset_id, username),
    CONSTRAINT fk_asset_accounts_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

SET @has_value := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'sync_log' AND COLUMN_NAME = 'sync_type'
      AND COLUMN_TYPE LIKE '%''agent_inventory''%'
);
SET @sql := IF(@has_value = 0,
    'ALTER TABLE sync_log MODIFY COLUMN sync_type ENUM(''knowledge_base'',''host_detections'',''exploit_intel'',''notifications'',''agent_inventory'') NOT NULL',
    'SELECT ''sync_log.sync_type already has agent_inventory - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
