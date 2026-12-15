-- Gives each signing key, from the oldest to the newest (CRY-4).
SELECT kid, public_key, seed_sealed, external_key_ref, state, created_at, activate_at, retire_at,
    remove_at
FROM pqauth_signing_keys
ORDER BY created_at, kid COLLATE "C"
