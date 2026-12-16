-- Gives a user for an administrator, with the global roles and the ban in effect (ADM-1). Each
-- row has one role. This statement also reads a deleted user. Thus it is in the list of
-- exceptions (STO-19).
-- Parameters: $1 the user, $2 the time now.
SELECT
    u.id, u.email, u.email_verified_at, u.name, u.created_at, pr.deleted_at,
    r.role AS "role?", b.reason AS "reason?", b.banned_by, b.created_at AS "banned_at?",
    b.expires_at
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
LEFT JOIN pqauth_global_roles AS r ON r.user_id = u.id
LEFT JOIN pqauth_bans AS b
    ON b.user_id = u.id AND (b.expires_at IS NULL OR b.expires_at > $2)
WHERE u.id = $1
ORDER BY r.role COLLATE "C"
