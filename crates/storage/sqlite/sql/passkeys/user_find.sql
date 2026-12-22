-- Finds a user that is not deleted (PKY-4, STO-19, STO-20). The batch of create_passkey runs
-- it first. SQLite has one writer, and the batch takes the write lock at its start. Thus a
-- deletion of the user at the same time runs before or after the full batch.
-- Parameters: ? the user.
SELECT 1 AS "user!: i64"
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = ? AND pr.deleted_at IS NULL
