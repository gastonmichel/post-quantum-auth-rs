-- Deletes the earlier step-up code of a session (TFA-6, SES-5). The foreign key deletes its
-- flow row (STO-14). The batch of replace_step_up_code runs it before it writes the new code.
-- Parameters: $1 the session.
DELETE FROM pqauth_challenges
WHERE id IN (
    SELECT f.challenge_id FROM pqauth_second_factor_codes AS f WHERE f.session_id = $1
)
