-- Writes the active signing key (TOK-2). The unique index of the active key and the
-- primary key refuse a second active key and a known kid. Then no row changes.
-- Parameters: ? the kid, ? the public key, ? the sealed seed, ? its key version, ? the
-- external key, ? created_at, ? activate_at.
INSERT INTO pqauth_signing_keys (
    kid, suite, algorithm, public_key, seed_sealed, sealed_key_version, external_key_ref,
    state, created_at, activate_at, retire_at, remove_at
)
VALUES (?, 1, 'ML-DSA-65', ?, ?, ?, ?, 'active', ?, ?, NULL, NULL)
ON CONFLICT DO NOTHING
