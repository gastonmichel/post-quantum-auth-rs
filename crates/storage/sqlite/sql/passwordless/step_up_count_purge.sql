-- Counts the step-up rows that a purge of a user removes (SES-5, STO-2, STO-19). A row
-- belongs to the user of its challenge. The kernel statement user_count_purge.sql first
-- finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "step_ups!: i64"
FROM pqauth_pending_step_ups AS p
JOIN pqauth_challenges AS c ON c.id = p.challenge_id
WHERE c.user_id = ?
