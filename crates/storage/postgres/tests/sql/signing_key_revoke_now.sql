-- The fixture of the race tests: retires a signing key at once (TOK-2).
-- Parameters: $1 the kid.
UPDATE pqauth_signing_keys
SET state = 'retired', retire_at = now(), remove_at = now(), seed_sealed = NULL,
    sealed_key_version = NULL
WHERE kid = $1
