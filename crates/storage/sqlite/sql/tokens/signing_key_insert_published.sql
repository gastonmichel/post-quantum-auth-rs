-- Writes the next signing key, if the expected key is active (TOK-2). The unique index of
-- the published key and the primary key refuse a second published key and a known kid.
-- Then no row changes.
-- Parameters: ? the kid, ? the public key, ? the sealed seed, ? its key version, ? the
-- external key, ? created_at, ? activate_at, ? the kid of the active key.
INSERT INTO pqauth_signing_keys (
    kid, suite, algorithm, public_key, seed_sealed, sealed_key_version, external_key_ref,
    state, created_at, activate_at, retire_at, remove_at
)
SELECT ?, 1, 'ML-DSA-65', ?, ?, ?, ?, 'published',
    ?, ?, NULL, NULL
WHERE EXISTS (
    SELECT 1 FROM pqauth_signing_keys AS k WHERE k.kid = ? AND k.state = 'active'
)
ON CONFLICT DO NOTHING
