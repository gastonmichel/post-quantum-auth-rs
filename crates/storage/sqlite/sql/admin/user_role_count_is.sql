-- Gives a row if a user is not deleted and has a given count of global roles (ADM-1, STO-3,
-- STO-19). Each list of an administrator has it as a guard for the user and for the administrator.
-- The guard global_role_exists.sql then finds each role of the read. Thus the user has exactly
-- these roles.
-- Parameters: ? the user, ? the count.
SELECT 1 AS "active!: i64"
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = ?
    AND pr.deleted_at IS NULL
    AND (SELECT count(*) FROM pqauth_global_roles AS r WHERE r.user_id = u.id) = ?
