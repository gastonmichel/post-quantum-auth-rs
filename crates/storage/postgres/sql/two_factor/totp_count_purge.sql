-- Counts the TOTP rows that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: $1 the identifier of the user.
SELECT count(*) AS "totp!" FROM pqauth_totp WHERE user_id = $1
