-- Finds a user that is not deleted (TFA-4, STO-19, STO-20). The batches of remove_factors
-- and of import_totp run it first. SQLite has one writer, and the batch takes the write
-- lock at its start. Thus a deletion of the user waits for the batch, and a deleted user
-- keeps its rows.
-- Parameters: ? the user.
SELECT 1 AS "user!: i64"
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = ? AND pr.deleted_at IS NULL
