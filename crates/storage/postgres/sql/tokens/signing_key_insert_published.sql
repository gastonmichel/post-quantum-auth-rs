-- Writes the next signing key, if the expected key is active (TOK-2). The unique index of
-- the published key and the primary key refuse a second published key and a known kid.
-- Then no row changes.
-- Parameters: $1 the kid, $2 the public key, $3 the sealed seed, $4 its key version, $5 the
-- external key, $6 created_at, $7 activate_at, $8 the kid of the active key.
INSERT INTO pqauth_signing_keys (
    kid, suite, algorithm, public_key, seed_sealed, sealed_key_version, external_key_ref,
    state, created_at, activate_at, retire_at, remove_at
)
SELECT $1::text, 1, 'ML-DSA-65', $2::bytea, $3::bytea, $4::bigint, $5::text, 'published',
    $6::timestamptz, $7::timestamptz, NULL, NULL
WHERE EXISTS (
    SELECT 1 FROM pqauth_signing_keys AS k WHERE k.kid = $8 AND k.state = 'active'
)
ON CONFLICT DO NOTHING
