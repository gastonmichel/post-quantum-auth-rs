-- Creates the table of the applied migrations if it does not exist (STO-7).
-- The runner sends this file with the runtime API, because the table can be absent.
-- applied_at is a count of Unix microseconds (STO-4).
-- Parameters: none.
CREATE TABLE IF NOT EXISTS pqauth_migrations (
    namespace TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    checksum BLOB NOT NULL,
    applied_at INTEGER NOT NULL,
    PRIMARY KEY (namespace, version)
) STRICT
