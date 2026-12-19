-- Makes the table of the counters in the Durable Object, if it is not there (STO-8).
-- The table is the table of the SQLite store. The test in tests/schema.rs compares the two files.
CREATE TABLE IF NOT EXISTS pqauth_counters (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    value BLOB
) STRICT;
CREATE INDEX IF NOT EXISTS pqauth_counters_window_end ON pqauth_counters (window_end);
