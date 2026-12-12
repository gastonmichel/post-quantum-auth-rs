-- Finds the user with an address, by its lowercase form. The principal of the user is
-- not deleted (CRD-1, STO-19, STO-20).
-- Parameters: $1 the lowercase form of the address.
SELECT u.id, u.email, u.email_verified_at, u.name
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.email_normalized = $1 AND pr.deleted_at IS NULL
