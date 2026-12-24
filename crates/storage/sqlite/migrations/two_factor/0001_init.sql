-- The tables of the two-factor feature: the TOTP factor of a user and the recovery codes
-- of a user (TFA-2, TFA-3, TFA-4, CRY-3, STO-12).
-- Each table is STRICT (STO-13). Each foreign key names its delete action, and each
-- foreign key column has an index (STO-14).

-- The TOTP factor of a user. A user has one factor, thus the user is the primary key.
-- enrollment_id identifies one enrollment. A new enrollment gets a new identifier. The
-- confirmation and the acceptance of a step change the row only for the examined
-- enrollment (TFA-3).
-- secret is the seed, sealed under seal/totp-seed with the user as the row. Its key
-- version is also in sealed_key_version, with an index (CRY-3). algorithm records the hash
-- of the secret (TFA-2). last_step is the last time step that the server accepted. The
-- server accepts only a later step (TFA-3).
CREATE TABLE pqauth_totp (
    user_id TEXT PRIMARY KEY REFERENCES pqauth_users (id) ON DELETE CASCADE,
    enrollment_id TEXT NOT NULL CHECK (length(enrollment_id) = 36),
    secret BLOB NOT NULL,
    sealed_key_version INTEGER NOT NULL CHECK (sealed_key_version >= 0),
    algorithm TEXT NOT NULL CHECK (algorithm IN ('sha256')),
    status TEXT NOT NULL CHECK (status IN ('pending', 'active')),
    last_step INTEGER CHECK (last_step >= 0),
    created_at INTEGER NOT NULL,
    confirmed_at INTEGER
) STRICT;

CREATE INDEX pqauth_totp_sealed_key_version ON pqauth_totp (sealed_key_version);

-- The recovery codes of a user, one row for each code (TFA-4). mac is the keyed MAC of
-- the code under the root key version mac_key_version (CRY-3). A code stays on its version
-- until the user makes new codes. used_at is null while the code is not used.
CREATE TABLE pqauth_recovery_codes (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    user_id TEXT NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    mac_key_version INTEGER NOT NULL CHECK (mac_key_version >= 0),
    mac BLOB NOT NULL CHECK (length(mac) = 32),
    created_at INTEGER NOT NULL,
    used_at INTEGER,
    UNIQUE (mac_key_version, mac)
) STRICT;

CREATE INDEX pqauth_recovery_codes_user_id ON pqauth_recovery_codes (user_id);

-- The choice of a user to use a passkey as a second factor (PKY-12). A row shows that the
-- user turned it on. The choice has an effect only while the user has a passkey.
CREATE TABLE pqauth_passkey_factors (
    user_id TEXT PRIMARY KEY REFERENCES pqauth_users (id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL
) STRICT;
