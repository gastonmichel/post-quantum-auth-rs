-- Counts the recovery code rows that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "codes!: i64" FROM pqauth_recovery_codes WHERE user_id = ?
