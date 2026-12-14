-- The first kernel migration (STO-7).
-- pqauth_counters holds the counters of the SQL-backed key-value port (STO-8).
-- value holds the value of a key that the port sets, and it is NULL for a counter.
-- The table is UNLOGGED: Postgres writes no write-ahead log for it, and it empties
-- the table after a crash. A lost counter only starts its window again (STO-8).
CREATE UNLOGGED TABLE pqauth_counters (
    key text PRIMARY KEY,
    count bigint NOT NULL,
    window_end timestamptz NOT NULL,
    value bytea
);
-- The cleanup of expired rows finds them with this index, not with a scan (STO-8).
CREATE INDEX pqauth_counters_window_end ON pqauth_counters (window_end);
