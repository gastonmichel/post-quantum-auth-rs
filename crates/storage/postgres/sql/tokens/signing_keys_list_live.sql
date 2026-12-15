-- Gives each signing key that is not retired, from the oldest to the newest (CRY-4, TOK-2).
SELECT kid, public_key, seed_sealed, external_key_ref, state, created_at, activate_at, retire_at,
    remove_at
FROM pqauth_signing_keys
WHERE state <> 'retired'
ORDER BY created_at, kid COLLATE "C"
