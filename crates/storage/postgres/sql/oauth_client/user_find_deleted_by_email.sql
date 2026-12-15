-- Finds the deleted user with an address, by its lowercase form (CRD-1, OAC-5, STO-19,
-- STO-20). A deleted account keeps its address until the purge.
-- Parameters: $1 the lowercase form of the address.
SELECT u.id
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.email_normalized = $1 AND pr.deleted_at IS NOT NULL
