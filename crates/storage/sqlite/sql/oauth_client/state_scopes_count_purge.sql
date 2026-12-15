-- Counts the scope rows of the link flows that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "scopes!: i64"
FROM pqauth_oauth_state_scopes AS o
JOIN pqauth_oauth_states AS s ON s.challenge_id = o.challenge_id
WHERE s.user_id = ?
