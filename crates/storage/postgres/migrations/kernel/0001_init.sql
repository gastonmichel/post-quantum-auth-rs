-- The first kernel migration (STO-7).
-- pqauth_counters holds the counters of the SQL-backed key-value port (STO-8).
CREATE TABLE pqauth_counters (
    key text PRIMARY KEY,
    count bigint NOT NULL,
    window_end timestamptz NOT NULL
);
