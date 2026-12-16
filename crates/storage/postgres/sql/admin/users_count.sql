-- Counts the users of the filters (ADM-1, API-8). users_list.sql has the same filters. An
-- administrator can count the deleted users. Thus the statement is in the list of exceptions
-- (STO-19).
-- Parameters: $1 true for the deleted users, $2 the start of the address or null, $3 a role or
-- null, $4 true for the users with a ban in effect, false for the others, or null, $5 the time
-- now.
SELECT count(*) AS "users!"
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
