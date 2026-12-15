-- Writes the active signing key (TOK-2). The unique index of the active key and the
-- primary key refuse a second active key and a known kid. Then no row changes.
-- Parameters: $1 the kid, $2 the public key, $3 the sealed seed, $4 its key version, $5 the
-- external key, $6 created_at, $7 activate_at.
INSERT INTO pqauth_signing_keys (
    kid, suite, algorithm, public_key, seed_sealed, sealed_key_version, external_key_ref,
    state, created_at, activate_at, retire_at, remove_at
)
VALUES ($1, 1, 'ML-DSA-65', $2, $3, $4, $5, 'active', $6, $7, NULL, NULL)
ON CONFLICT DO NOTHING
