-- The fixture of the race tests: locks the row of a challenge (PWL-7). A claim of the
-- challenge then waits.
-- Parameters: $1 the identifier of the challenge.
SELECT id FROM pqauth_challenges WHERE id = $1 FOR UPDATE
