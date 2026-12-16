-- Counts the users of the filters (ADM-1, API-8). users_list.sql has the same filters. An
-- administrator can count the deleted users. Thus the statement is in the list of exceptions
-- (STO-19).
-- Parameters: ? 1 for the deleted users, ? the start of the address or null, three times, ? a role
-- or null, two times, ? 1 for the users with a ban in effect, 0 for the others, or null, two
-- times, ? the time now.
SELECT count(*) AS "users!: i64"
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
