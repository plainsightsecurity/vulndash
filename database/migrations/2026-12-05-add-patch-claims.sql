-- ---------------------------------------------------------------------------
-- 2026-12-05: "Mark as patched" and the "since you last signed in" banner
--
--   patch_claims          a finding someone has marked as patched, waiting
--                         for Qualys to confirm it (PatchClaimRepository).
--                         One row per open detection, shared by everyone who
--                         can see the host (decision 2026-12-05) - it's a
--                         fact about the host, not a personal view setting
--                         like hidden_issues. Keyed by the detection and
--                         cascading from it: on this agent-only platform a
--                         fix shows up as the sync deleting the detection
--                         (HostSyncWriter), which takes the mark with it.
--                         marked_at is UTC, like hd.last_found it's compared
--                         with: a last_found after the mark means the agent
--                         scanned and still found it ("still detected").
--                         Marking again resets marked_at. asset_id is carried
--                         so a host's marks can be counted without a join.
--
--   idx_detections_created_at
--                         the banner counts findings that first reached the
--                         dashboard since the account's previous sign-in
--                         (hd.created_at), across the whole scope on every
--                         dashboard load.
--
-- New table and a new index only; nothing existing changes, so no
-- pre-migration diagnostic.
--
-- Idempotent: CREATE TABLE IF NOT EXISTS, and the index is added only when
-- information_schema says it's missing (MySQL 8 has no ADD INDEX IF NOT EXISTS).
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS patch_claims (
    detection_id BIGINT UNSIGNED NOT NULL,
    asset_id     INT UNSIGNED    NOT NULL,
    marked_by    INT UNSIGNED    DEFAULT NULL,
    marked_at    DATETIME        NOT NULL,
    PRIMARY KEY (detection_id),
    KEY idx_patch_claims_asset (asset_id),
    KEY fk_patch_claims_user (marked_by),
    CONSTRAINT fk_patch_claims_detection FOREIGN KEY (detection_id) REFERENCES host_detections (id) ON DELETE CASCADE,
    CONSTRAINT fk_patch_claims_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT fk_patch_claims_user FOREIGN KEY (marked_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

SET @idx_exists := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE() AND table_name = 'host_detections' AND index_name = 'idx_detections_created_at'
);
SET @sql := IF(@idx_exists = 0,
    'ALTER TABLE host_detections ADD KEY idx_detections_created_at (created_at)',
    'DO 0');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
