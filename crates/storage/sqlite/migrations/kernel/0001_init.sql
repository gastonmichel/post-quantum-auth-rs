-- The first kernel migration (STO-7).
-- pqauth_counters holds the counters of the SQL-backed key-value port (STO-8).
-- value holds the value of a key that the port sets, and it is NULL for a counter.
-- A time is a count of Unix microseconds (STO-4). Each table is STRICT (STO-13).
CREATE TABLE pqauth_counters (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    value BLOB
) STRICT;
-- The cleanup of expired rows finds them with this index, not with a scan (STO-8).
CREATE INDEX pqauth_counters_window_end ON pqauth_counters (window_end);
