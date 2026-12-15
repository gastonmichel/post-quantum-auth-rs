-- Counts the email code rows that a purge of a user removes (TFA-6, STO-2, STO-19). A row
-- belongs to the user of its challenge. The kernel statement user_count_purge.sql first
-- finds the deleted user.
-- Parameters: $1 the identifier of the user.
SELECT count(*) AS "codes!"
FROM pqauth_second_factor_codes AS f
JOIN pqauth_challenges AS c ON c.id = f.challenge_id
WHERE c.user_id = $1
