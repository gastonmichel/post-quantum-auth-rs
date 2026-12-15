-- Counts the handoff rows that a purge of a user removes (PWL-7, STO-2, STO-19). A row
-- belongs to the user of its challenge. The kernel statement user_count_purge.sql first
-- finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "handoffs!: i64"
FROM pqauth_handoffs AS h
JOIN pqauth_challenges AS c ON c.id = h.challenge_id
WHERE c.user_id = ?
