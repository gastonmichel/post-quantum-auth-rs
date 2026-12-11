-- The first kernel migration (STO-7).
-- pqauth_counters holds the counters of the SQL-backed key-value port (STO-8).
-- A time is a count of Unix microseconds (STO-4). Each table is STRICT (STO-13).
CREATE TABLE pqauth_counters (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    window_end INTEGER NOT NULL
) STRICT;
