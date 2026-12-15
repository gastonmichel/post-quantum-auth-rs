-- Makes a published signing key active (TOK-2). It is the second statement of the
-- activation batch.
-- Parameters: ? the time of the start, ? the kid.
UPDATE pqauth_signing_keys
SET state = 'active', activate_at = ?
WHERE kid = ? AND state = 'published'
