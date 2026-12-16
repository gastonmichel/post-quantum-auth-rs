-- Gives the global roles of a user who is not deleted, in alphabetical sequence (ADM-1,
-- STO-19). Each access to an admin route and each batch of an administrator uses it.
-- Parameters: $1 the user.
SELECT r.role
FROM pqauth_global_roles AS r
JOIN pqauth_principals AS pr ON pr.id = r.user_id
WHERE r.user_id = $1 AND pr.deleted_at IS NULL
ORDER BY r.role COLLATE "C"
