-- The tables of the API keys: the keys of each kind of principal, and their scopes
-- (AKY-1, AKY-3, STO-11).
-- Each table is STRICT (STO-13).
-- Each foreign key names its delete action, and each foreign key column has an index
-- (STO-14).

-- One row for each API key. owner_id is the principal that owns the key (AKY-3, STO-20).
-- created_by is the user who made the key. A purge of that user clears the column, and a key
-- of a different owner stays. display_prefix is the eight characters after pqk_. key_digest
-- is the digest of the key. The key itself is not in the database (CRY-5). rate_limit is the
-- maximum count of requests in one minute, or null for no limit. expires_at is null for a key
-- with no expiry. expiry_notice_at is the time of the notice for the value of expires_at.
CREATE TABLE pqauth_api_keys (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    owner_id TEXT NOT NULL REFERENCES pqauth_principals (id) ON DELETE CASCADE,
    created_by TEXT REFERENCES pqauth_users (id) ON DELETE SET NULL,
    name TEXT NOT NULL CHECK (name <> ''),
    display_prefix TEXT NOT NULL CHECK (length(display_prefix) = 8),
    key_digest BLOB NOT NULL UNIQUE CHECK (length(key_digest) = 32),
    rate_limit INTEGER CHECK (rate_limit > 0),
    expires_at INTEGER,
    expiry_notice_at INTEGER,
    last_used_at INTEGER,
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX pqauth_api_keys_owner_id ON pqauth_api_keys (owner_id);
CREATE INDEX pqauth_api_keys_created_by ON pqauth_api_keys (created_by);
-- The maintenance call reads the keys by their expiry time (STO-9).
CREATE INDEX pqauth_api_keys_expires_at ON pqauth_api_keys (expires_at);

-- The scopes of an API key in the form resource:action, one row for each scope (STO-11). The
-- primary key starts with api_key_id. Thus it is also the index of the foreign key.
CREATE TABLE pqauth_api_key_scopes (
    api_key_id TEXT NOT NULL REFERENCES pqauth_api_keys (id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (api_key_id, scope)
) STRICT;
