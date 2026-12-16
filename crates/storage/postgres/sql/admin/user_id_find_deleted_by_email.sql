-- Finds the identifier of the deleted user who has an address (ADM-4, STO-19). A deleted user
-- keeps the address until the purge.
-- Parameters: $1 the lowercase form of the address.
SELECT u.id
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.email_normalized = $1 AND pr.deleted_at IS NOT NULL
