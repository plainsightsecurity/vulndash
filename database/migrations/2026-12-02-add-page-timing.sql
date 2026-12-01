-- ---------------------------------------------------------------------------
-- 2026-12-02: page_timing - how long each page takes to build, for the
-- Performance section of the API Usage page's Server panel (one of the
-- signs that the server needs a bigger plan). Written by
-- src/Lib/PageTiming.php at the end of every web request.
--
-- One row per page per day - running totals, not one row per request - so
-- it stays a few hundred rows however busy the site gets. "page" is the PHP
-- script that ran (e.g. /vulnerabilities, /admin/users), never the query
-- string, so nothing a user typed is stored. Rows older than 35 days are
-- pruned automatically.
--
-- Idempotent: CREATE TABLE IF NOT EXISTS, safe to run more than once.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS page_timing (
    day        DATE NOT NULL,
    page       VARCHAR(100) NOT NULL,
    requests   INT UNSIGNED NOT NULL DEFAULT 0,
    total_ms   BIGINT UNSIGNED NOT NULL DEFAULT 0,
    max_ms     INT UNSIGNED NOT NULL DEFAULT 0,
    slow       INT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (day, page)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
