-- Counts the rows of the choice of a passkey that a purge of a user removes (PKY-12, STO-2,
-- STO-19). The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "choices!: i64" FROM pqauth_passkey_factors WHERE user_id = ?
