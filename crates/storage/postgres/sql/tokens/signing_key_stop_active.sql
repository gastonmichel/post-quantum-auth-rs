-- Stops the active signing key, if the next key is published (TOK-2). The statement erases
-- the seed, because the key does not sign again. It is the first statement of the
-- activation batch.
-- Parameters: $1 retire_at, $2 remove_at, $3 the kid of the next key.
UPDATE pqauth_signing_keys
SET state = 'retiring', retire_at = $1, remove_at = $2, seed_sealed = NULL,
    sealed_key_version = NULL
WHERE state = 'active' AND EXISTS (
    SELECT 1 FROM pqauth_signing_keys AS k WHERE k.kid = $3 AND k.state = 'published'
)
