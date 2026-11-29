-- ---------------------------------------------------------------------------
-- 2026-11-29: assets.last_boot, qualys_first_found, serial_number,
-- hardware_uuid
--
-- Fields Qualys's plain Host List endpoint (details=All) returns for an
-- agent host but Host List Detection doesn't - confirmed against a real
-- agent host with scripts/diagnose_host_raw.php. Collected from the Host
-- List pull reconcile_asset_inventory.php already makes, so no extra API
-- calls. Written by HostSyncWriter::updateHostListFields(), and only ever
-- filled or replaced, never cleared, so they refresh when reconcile runs
-- (decision 2026-11-29), not on every detection sync.
--
--   last_boot           Qualys LAST_BOOT
--   qualys_first_found  Qualys FIRST_FOUND_DATE - when Qualys first saw the
--                       host, as distinct from created_at (when this app
--                       first stored it)
--   serial_number       Qualys SERIAL_NUMBER
--   hardware_uuid       Qualys HARDWARE_UUID
--
-- All nullable with no default: NULL until reconcile next runs, and for any
-- host Qualys doesn't report them for. Additive only - nothing reads them
-- yet - so no pre-migration diagnostic.
--
-- Idempotent: each column is added only if missing. Uses information_schema
-- + PREPARE rather than ADD COLUMN IF NOT EXISTS, which is MariaDB-only.
-- ---------------------------------------------------------------------------

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'last_boot'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN last_boot DATETIME NULL DEFAULT NULL AFTER last_scan_date',
    'SELECT ''assets.last_boot already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'qualys_first_found'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN qualys_first_found DATETIME NULL DEFAULT NULL AFTER last_boot',
    'SELECT ''assets.qualys_first_found already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'serial_number'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN serial_number VARCHAR(255) NULL DEFAULT NULL AFTER qualys_first_found',
    'SELECT ''assets.serial_number already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'hardware_uuid'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN hardware_uuid VARCHAR(64) NULL DEFAULT NULL AFTER serial_number',
    'SELECT ''assets.hardware_uuid already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
