-- The fixture of the list tests: counts the sessions of a user (STO-3).
-- Parameters: ? the user.
SELECT count(*) FROM pqauth_sessions WHERE user_id = ?
