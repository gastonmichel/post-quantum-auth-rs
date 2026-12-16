-- Lists the users of the filters in the sequence of the identifiers, with the global roles and
-- the ban in effect (ADM-1, API-8). Each row has one role. The rows of one user are together.
-- The limit applies to the users, not to the rows. users_count.sql has the same filters. An
-- administrator can list the deleted users. Thus the statement is in the list of exceptions
-- (STO-19).
-- Parameters: ? 1 for the deleted users, ? the start of the address or null, three times, ? a role
-- or null, two times, ? 1 for the users with a ban in effect, 0 for the others, or null, two
-- times, ? the time now, ? the last user of the page before or an empty text,
-- ? the maximum count of users, ? the time now again.
SELECT
    u.id, u.email, u.email_verified_at, u.name, u.created_at, pr.deleted_at,
    r.role AS "role?", b.reason AS "reason?", b.banned_by, b.created_at AS "banned_at?",
    b.expires_at
FROM (
    SELECT u.id
    FROM pqauth_users AS u
    JOIN pqauth_principals AS pr ON pr.id = u.id
    WHERE (pr.deleted_at IS NOT NULL) = ?
        AND (? IS NULL OR substr(u.email_normalized, 1, length(?)) = ?)
        AND (? IS NULL OR EXISTS (
            SELECT 1 FROM pqauth_global_roles AS g WHERE g.user_id = u.id AND g.role = ?
        ))
        AND (? IS NULL OR ? = EXISTS (
            SELECT 1 FROM pqauth_bans AS g
            WHERE g.user_id = u.id AND (g.expires_at IS NULL OR g.expires_at > ?)
        ))
        AND u.id > ?
    ORDER BY u.id
    LIMIT ?
) AS page
JOIN pqauth_users AS u ON u.id = page.id
JOIN pqauth_principals AS pr ON pr.id = page.id
LEFT JOIN pqauth_global_roles AS r ON r.user_id = page.id
LEFT JOIN pqauth_bans AS b
    ON b.user_id = page.id AND (b.expires_at IS NULL OR b.expires_at > ?)
ORDER BY u.id, r.role
