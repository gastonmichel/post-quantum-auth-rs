-- The fixture of the profile tests: reads the time of the last change of a user (API-9).
-- Parameters: ? the identifier of the user.
SELECT updated_at FROM pqauth_users WHERE id = ?
