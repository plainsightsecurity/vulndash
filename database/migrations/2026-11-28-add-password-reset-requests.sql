-- ---------------------------------------------------------------------------
-- 2026-11-28: password_reset_requests - per-IP rate limit for the
-- forgot-password form. See src/Lib/PasswordResetThrottle.php.
--
-- One row per forgot-password submission from an IP, whether or not the
-- username/email matched an account: counting only real accounts would make
-- the throttle itself reveal which ones exist. Kept separate from
-- login_throttle so reset requests never count towards a sign-in block (or
-- the reverse). Rows prune themselves once outside the 15-minute window, so
-- the table stays tiny and needs no cron job.
--
-- Idempotent: CREATE TABLE IF NOT EXISTS, safe to run more than once.
-- Additive only - nothing existing is altered.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS password_reset_requests (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    ip_address    VARCHAR(45) NOT NULL,
    requested_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_password_reset_requests_ip_time (ip_address, requested_at),
    KEY idx_password_reset_requests_time (requested_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
