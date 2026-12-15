-- Writes the flow row of a step-up link, after its challenge row (SES-5, STO-12).
-- Parameters: $1 the challenge, $2 the session.
INSERT INTO pqauth_pending_step_ups (challenge_id, session_id)
VALUES ($1, $2)
