-- Stops the active signing key, if the next key is published (TOK-2). The statement erases
-- the seed, because the key does not sign again. It is the first statement of the
-- activation batch.
-- Parameters: ? retire_at, ? remove_at, ? the kid of the next key.
UPDATE pqauth_signing_keys
SET state = 'retiring', retire_at = ?, remove_at = ?, seed_sealed = NULL,
    sealed_key_version = NULL
WHERE state = 'active' AND EXISTS (
    SELECT 1 FROM pqauth_signing_keys AS k WHERE k.kid = ? AND k.state = 'published'
)
