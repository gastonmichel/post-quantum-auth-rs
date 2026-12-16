-- Finds the identifier of the user who has an address and is not deleted (ADM-4, STO-19).
-- Parameters: $1 the lowercase form of the address.
SELECT u.id
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.email_normalized = $1 AND pr.deleted_at IS NULL
