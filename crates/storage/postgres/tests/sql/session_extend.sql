-- The fixture of the race tests: moves the idle limit of a session (SES-2, STO-9).
-- Parameters: $1 the identifier, $2 the new idle limit.
UPDATE pqauth_sessions SET idle_expires_at = $2 WHERE id = $1
