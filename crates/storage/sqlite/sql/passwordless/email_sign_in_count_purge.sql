-- Counts the email sign-in rows that a purge of a user removes (STO-2, STO-19). A row
-- belongs to the user of its challenge. The kernel statement user_count_purge.sql first
-- finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "email_sign_ins!: i64"
FROM pqauth_pending_email_sign_ins AS s
JOIN pqauth_challenges AS c ON c.id = s.challenge_id
WHERE c.user_id = ?
