-- Finds a user that is not deleted (STO-19).
-- Parameters: $1 the identifier of the user.
SELECT id, email, email_verified_at, name
FROM pqauth_users
WHERE id = $1 AND deleted_at IS NULL
