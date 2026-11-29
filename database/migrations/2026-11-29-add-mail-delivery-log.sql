-- ---------------------------------------------------------------------------
-- 2026-11-29: mail_delivery_log - one row per email the app tries to send
-- through Resend (src/Lib/Mailer.php), so the dashboard's status panel can
-- show an "Email delivery" card: when the last email went out, and how many
-- failed in the last 24 hours. If Resend starts refusing mail (revoked key,
-- domain verification lapsed), every alert, notification and reset link
-- fails quietly - and email can't report its own failure, so the dashboard
-- is where it shows. See src/Lib/MailDelivery.php.
--
-- Deliberately holds no recipient, subject or body - only when, whether it
-- worked, and a short error. Kept 30 days (retention.mail_log_days, pruned
-- by scripts/prune_history.php).
--
-- Idempotent (CREATE TABLE IF NOT EXISTS). Apply with scripts/migrate.php.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS mail_delivery_log (
    id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    attempted_at DATETIME        NOT NULL,
    ok           TINYINT(1)      NOT NULL,
    error        VARCHAR(255)    NULL DEFAULT NULL,
    PRIMARY KEY (id),
    KEY idx_mail_delivery_attempted (attempted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
