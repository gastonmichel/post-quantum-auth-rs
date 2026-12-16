-- Lists the users of the filters in the sequence of the identifiers, with the global roles and
-- the ban in effect (ADM-1, API-8). Each row has one role. The rows of one user are together.
-- The limit applies to the users, not to the rows. users_count.sql has the same filters. An
-- administrator can list the deleted users. Thus the statement is in the list of exceptions
-- (STO-19).
-- Parameters: $1 true for the deleted users, $2 the start of the address or null, $3 a role or
-- null, $4 true for the users with a ban in effect, false for the others, or null, $5 the time
-- now, $6 the last user of the page before or null, $7 the maximum count of users.
SELECT
    u.id, u.email, u.email_verified_at, u.name, u.created_at, pr.deleted_at,
    r.role AS "role?", b.reason AS "reason?", b.banned_by, b.created_at AS "banned_at?",
    b.expires_at
FROM (
    SELECT u.id
    FROM pqauth_users AS u
    JOIN pqauth_principals AS pr ON pr.id = u.id
    WHERE (pr.deleted_at IS NOT NULL) = $1
        AND ($2::text IS NULL OR starts_with(u.email_normalized, $2))
        AND ($3::text IS NULL OR EXISTS (
            SELECT 1 FROM pqauth_global_roles AS g WHERE g.user_id = u.id AND g.role = $3
        ))
        AND ($4::boolean IS NULL OR $4 = EXISTS (
            SELECT 1 FROM pqauth_bans AS g
            WHERE g.user_id = u.id AND (g.expires_at IS NULL OR g.expires_at > $5)
        ))
        AND ($6::uuid IS NULL OR u.id > $6)
    ORDER BY u.id
    LIMIT $7
) AS page
JOIN pqauth_users AS u ON u.id = page.id
JOIN pqauth_principals AS pr ON pr.id = page.id
LEFT JOIN pqauth_global_roles AS r ON r.user_id = page.id
LEFT JOIN pqauth_bans AS b
    ON b.user_id = page.id AND (b.expires_at IS NULL OR b.expires_at > $5)
ORDER BY u.id, r.role COLLATE "C"
