-- The tables of the passkeys feature: the passkeys of a user and their transports (PKY-2,
-- PKY-4, STO-11).
-- Each foreign key names its delete action, and each foreign key column has an index
-- (STO-14).

-- A passkey of a user (PKY-4). credential_id is the identifier that the authenticator gave.
-- It is unique in the table. public_key is the COSE public key, and algorithm is its COSE
-- identifier (PKY-2). sign_count is the last signature counter that the server accepted. It
-- has 32 bits, thus the column is bigint (STO-13). user_verified_at_registration,
-- backup_eligible and backed_up are flags of the authenticator data. aaguid identifies the
-- model of the authenticator. last_used_at is null until the first accepted use.
CREATE TABLE pqauth_passkeys (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    credential_id bytea NOT NULL UNIQUE
        CHECK (octet_length(credential_id) BETWEEN 16 AND 1023),
    public_key bytea NOT NULL CHECK (octet_length(public_key) BETWEEN 1 AND 4096),
    algorithm smallint NOT NULL CHECK (algorithm IN (-49, -50, -48, -8, -7)),
    sign_count bigint NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    user_verified_at_registration boolean NOT NULL,
    backup_eligible boolean NOT NULL,
    backed_up boolean NOT NULL,
    aaguid bytea NOT NULL CHECK (octet_length(aaguid) = 16),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    created_at timestamptz NOT NULL,
    last_used_at timestamptz
);

CREATE INDEX pqauth_passkeys_user_id ON pqauth_passkeys (user_id);

-- The transports of a passkey, one row for each transport (STO-11). The server also stores
-- a value that it does not know, as WebAuthn recommends. The primary key starts with
-- passkey_id. Thus it is also the index of the foreign key.
CREATE TABLE pqauth_passkey_transports (
    passkey_id uuid NOT NULL REFERENCES pqauth_passkeys (id) ON DELETE CASCADE,
    transport text NOT NULL CHECK (char_length(transport) BETWEEN 1 AND 32),
    PRIMARY KEY (passkey_id, transport)
);
