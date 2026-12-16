-- Gives 1 if the user exists and is not deleted, and 0 if not (ADM-1, STO-19). Each batch of an
-- administrator runs it for the user and for the administrator.
-- Parameters: ? the user.
SELECT EXISTS (
    SELECT 1
    FROM pqauth_users AS u
    JOIN pqauth_principals AS pr ON pr.id = u.id
    WHERE u.id = ? AND pr.deleted_at IS NULL
) AS "active!: i64"
