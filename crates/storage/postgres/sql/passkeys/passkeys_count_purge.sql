-- Counts the passkey rows that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: $1 the identifier of the user.
SELECT count(*) AS "passkeys!" FROM pqauth_passkeys WHERE user_id = $1
