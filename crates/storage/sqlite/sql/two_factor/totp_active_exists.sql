-- Finds the active TOTP factor of a user whose principal is not deleted (PKY-12, TFA-8,
-- STO-19). The batches that remove a factor only if it is not the last one run it as a guard.
-- SQLite has one writer, and the batch takes the write lock at its start. Thus two removals of
-- one user run one after the other, and the second one sees the result of the first one.
-- Parameters: ? the user.
SELECT 1 AS "active!: i64"
FROM pqauth_totp AS t
JOIN pqauth_principals AS pr ON pr.id = t.user_id
WHERE t.user_id = ? AND t.status = 'active' AND pr.deleted_at IS NULL
