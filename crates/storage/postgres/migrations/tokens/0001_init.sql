-- The table of the tokens feature: the signing keys of the access tokens
-- (CRY-4, CRY-13, TOK-2).

-- One row for each signing key. kid is the RFC 9964 thumbprint of the public key. suite is
-- the number of the crypto suite, and algorithm is the JOSE name of the signature (CRY-8).
-- seed_sealed is the seed, sealed under seal/signing-key with the kid as the row. Its key
-- version is also in sealed_key_version, with an index (CRY-3). external_key_ref is the
-- identifier of a key in an external signer. Such a key has no seed here (CRY-13).
-- A key is published, then active, then retiring, then retired. Only a published key and
-- an active key have a seed. The seed goes away when the key stops to sign. The row of a
-- retired key stays, thus a revoked key cannot come back.
-- retire_at is the time when the key stopped to sign. remove_at is the time when the key
-- leaves the key set.
CREATE TABLE pqauth_signing_keys (
    kid text PRIMARY KEY,
    suite smallint NOT NULL CHECK (suite = 1),
    algorithm text NOT NULL CHECK (algorithm IN ('ML-DSA-65')),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 1952),
    seed_sealed bytea,
    sealed_key_version bigint CHECK (sealed_key_version >= 0),
    external_key_ref text,
    state text NOT NULL CHECK (state IN ('published', 'active', 'retiring', 'retired')),
    created_at timestamptz NOT NULL,
    activate_at timestamptz NOT NULL,
    retire_at timestamptz,
    remove_at timestamptz,
    CHECK ((seed_sealed IS NULL) = (sealed_key_version IS NULL)),
    CHECK (seed_sealed IS NULL OR external_key_ref IS NULL),
    CHECK (
        (state IN ('published', 'active'))
        = (seed_sealed IS NOT NULL OR (external_key_ref IS NOT NULL AND retire_at IS NULL))
    ),
    CHECK ((state IN ('retiring', 'retired')) = (retire_at IS NOT NULL)),
    CHECK ((retire_at IS NULL) = (remove_at IS NULL))
);

-- At most one key signs, and at most one key waits for its start (TOK-2).
CREATE UNIQUE INDEX pqauth_signing_keys_active
    ON pqauth_signing_keys (state) WHERE state = 'active';
CREATE UNIQUE INDEX pqauth_signing_keys_published
    ON pqauth_signing_keys (state) WHERE state = 'published';
CREATE INDEX pqauth_signing_keys_sealed_key_version
    ON pqauth_signing_keys (sealed_key_version);
