-- Creates the table of the applied migrations if it does not exist (STO-7).
-- The runner sends this file with the runtime API, because the table can be absent.
-- Parameters: none.
CREATE TABLE IF NOT EXISTS pqauth_migrations (
    namespace text NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    checksum bytea NOT NULL,
    applied_at timestamptz NOT NULL,
    PRIMARY KEY (namespace, version)
)
