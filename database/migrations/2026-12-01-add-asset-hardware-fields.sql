-- ---------------------------------------------------------------------------
-- 2026-12-01: assets.last_logged_on_user, manufacturer, model, cpu_name,
-- cpu_count, total_memory_mb, bios_description
--
-- Host Asset fields the nightly agent inventory sync now also asks for
-- (QualysApiClient::INVENTORY_FIELDS), so no extra API calls - confirmed
-- populated on a Windows, a macOS and a Linux agent host with
-- scripts/diagnose_hostasset_fields.php (2026-12-01). Written by
-- AgentInventoryWriter, only ever filled or replaced, never cleared - the
-- same rule as the other agent fields. Shown on an asset's Agent tab.
--
--   last_logged_on_user  Qualys lastLoggedOnUser (e.g. HORIZON\chris.crowson)
--   manufacturer         Qualys manufacturer (e.g. Dell Inc.)
--   model                Qualys model (e.g. OptiPlex_3000)
--   cpu_name             the name in Qualys's processor list, which has one
--                        entry per logical processor - the most common name
--   cpu_count            how many entries that list has
--   total_memory_mb      Qualys totalMemory, in MB
--   bios_description     Qualys biosDescription (on a Mac it repeats the model)
--
-- All nullable with no default: NULL until the inventory sync next runs, and
-- for any host Qualys doesn't report them for. Additive only - nothing reads
-- them until this release - so no pre-migration diagnostic.
--
-- Idempotent: each column is added only if missing. Uses information_schema
-- + PREPARE rather than ADD COLUMN IF NOT EXISTS, which is MariaDB-only.
-- ---------------------------------------------------------------------------

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'last_logged_on_user'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN last_logged_on_user VARCHAR(255) NULL DEFAULT NULL AFTER agent_last_checked_in',
    'SELECT ''assets.last_logged_on_user already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'manufacturer'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN manufacturer VARCHAR(255) NULL DEFAULT NULL AFTER last_logged_on_user',
    'SELECT ''assets.manufacturer already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'model'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN model VARCHAR(255) NULL DEFAULT NULL AFTER manufacturer',
    'SELECT ''assets.model already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'cpu_name'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN cpu_name VARCHAR(255) NULL DEFAULT NULL AFTER model',
    'SELECT ''assets.cpu_name already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'cpu_count'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN cpu_count SMALLINT UNSIGNED NULL DEFAULT NULL AFTER cpu_name',
    'SELECT ''assets.cpu_count already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'total_memory_mb'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN total_memory_mb INT UNSIGNED NULL DEFAULT NULL AFTER cpu_count',
    'SELECT ''assets.total_memory_mb already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists := (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'assets' AND COLUMN_NAME = 'bios_description'
);
SET @sql := IF(@col_exists = 0,
    'ALTER TABLE assets ADD COLUMN bios_description VARCHAR(255) NULL DEFAULT NULL AFTER total_memory_mb',
    'SELECT ''assets.bios_description already exists - nothing to do'' AS note');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
