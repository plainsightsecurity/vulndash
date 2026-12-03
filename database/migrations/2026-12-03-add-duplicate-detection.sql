-- ---------------------------------------------------------------------------
-- 2026-12-03: possible duplicate assets - MAC addresses, and per-account
-- "not a duplicate" dismissals
--
-- A reinstalled agent, or a rebuilt machine, gets a new Qualys host id, so
-- the same machine ends up as two asset rows: the old one stops reporting
-- and the new one carries on. The Possible duplicates page
-- (public/duplicates.php, DuplicateAssetFinder) groups records that share a
-- hardware UUID, serial number, MAC address or hostname. Report only:
-- nothing is uninstalled or hidden from counts (decision 2026-12-03).
--
--   asset_mac_addresses   each host's MAC addresses, from the networkInterface
--                         section of the nightly Host Asset search
--                         (QualysApiClient::INVENTORY_FIELDS) - no extra API
--                         calls. Replaced per host each run, like
--                         asset_accounts. mac is 12 upper-case hex digits with
--                         no separators. Every interface is stored, virtual
--                         ones included; DuplicateAssetFinder decides which
--                         count as evidence, so that rule can change without a
--                         re-sync. Indexed by mac for "which hosts share it".
--
--   asset_duplicate_dismissals
--                         "Not a duplicate", per account (decision 2026-12-03,
--                         same scoping as hidden_issues): one row per pair of
--                         assets, lower id first. A group stays hidden for that
--                         account only while every pair in it is dismissed, so
--                         a new record joining the group brings it back.
--
-- Both cascade on asset delete; dismissals also on user delete.
-- New tables only, nothing existing changes - so no pre-migration diagnostic.
--
-- Idempotent: CREATE TABLE IF NOT EXISTS.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS asset_mac_addresses (
    asset_id       INT UNSIGNED NOT NULL,
    mac            CHAR(12)     NOT NULL,
    interface_name VARCHAR(255) NOT NULL DEFAULT '',
    PRIMARY KEY (asset_id, mac),
    KEY idx_asset_mac_addresses_mac (mac),
    CONSTRAINT fk_asset_mac_addresses_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS asset_duplicate_dismissals (
    user_id       INT UNSIGNED NOT NULL,
    asset_id_low  INT UNSIGNED NOT NULL,
    asset_id_high INT UNSIGNED NOT NULL,
    dismissed_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, asset_id_low, asset_id_high),
    KEY idx_dup_dismissals_low (asset_id_low),
    KEY idx_dup_dismissals_high (asset_id_high),
    CONSTRAINT fk_dup_dismissals_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_dup_dismissals_low FOREIGN KEY (asset_id_low) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT fk_dup_dismissals_high FOREIGN KEY (asset_id_high) REFERENCES assets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
