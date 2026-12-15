-- Deletes the earlier step-up link of a session (SES-5). The foreign key deletes its flow
-- row (STO-14). The batch of replace_step_up runs it before it writes the new link.
-- Parameters: $1 the session.
DELETE FROM pqauth_challenges
WHERE id IN (SELECT p.challenge_id FROM pqauth_pending_step_ups AS p WHERE p.session_id = $1)
