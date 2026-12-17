-- Finds a user whose principal is not deleted, with the image of the user (API-9, STO-19, STO-20).
-- Parameters: $1 the identifier of the user.
SELECT u.id, u.email, u.email_verified_at, u.name, u.image_url
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = $1 AND pr.deleted_at IS NULL
