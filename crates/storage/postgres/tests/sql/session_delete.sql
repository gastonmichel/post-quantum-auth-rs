-- The fixture of the race tests: deletes a session (PWL-7, SES-6).
-- Parameters: $1 the identifier of the session.
DELETE FROM pqauth_sessions WHERE id = $1
