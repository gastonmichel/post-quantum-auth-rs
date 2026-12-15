-- Counts the flow rows of the links that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "states!: i64" FROM pqauth_oauth_states WHERE user_id = ?
