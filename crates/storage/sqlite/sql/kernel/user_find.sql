-- Finds a user that is not deleted (STO-19).
-- Parameters: ? the identifier of the user.
SELECT id, email, email_verified_at, name
FROM pqauth_users
WHERE id = ? AND deleted_at IS NULL
