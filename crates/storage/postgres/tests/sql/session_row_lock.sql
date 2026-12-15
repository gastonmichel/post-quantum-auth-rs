-- The fixture of the race tests: locks the row of a session (PWL-7). A delete of the
-- session then waits.
-- Parameters: $1 the identifier of the session.
SELECT id FROM pqauth_sessions WHERE id = $1 FOR UPDATE
