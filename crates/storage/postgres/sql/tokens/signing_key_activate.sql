-- Makes a published signing key active (TOK-2). It is the second statement of the
-- activation batch.
-- Parameters: $1 the time of the start, $2 the kid.
UPDATE pqauth_signing_keys
SET state = 'active', activate_at = $1
WHERE kid = $2 AND state = 'published'
