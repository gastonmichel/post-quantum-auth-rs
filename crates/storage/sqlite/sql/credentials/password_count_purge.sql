-- Counts the password rows that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "passwords!: i64" FROM pqauth_passwords WHERE user_id = ?
