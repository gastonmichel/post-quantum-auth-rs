-- Finds the password of a user whose principal is not deleted (STO-19, STO-20).
-- Parameters: $1 the identifier of the user.
SELECT p.hash, p.pepper_version, p.reset_required_at, p.updated_at
FROM pqauth_passwords AS p
JOIN pqauth_principals AS pr ON pr.id = p.user_id
WHERE p.user_id = $1 AND pr.deleted_at IS NULL
