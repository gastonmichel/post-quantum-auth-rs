-- The fixture of the test with a corrupt row: counts the sessions of a user (STO-3).
-- Parameters: $1 the user.
SELECT count(*) FROM pqauth_sessions WHERE user_id = $1
