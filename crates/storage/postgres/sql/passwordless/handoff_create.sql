-- Writes the flow row of a handoff code, after its challenge row (PWL-7, STO-12).
-- Parameters: $1 the challenge, $2 the source session, $3 the PKCE challenge.
INSERT INTO pqauth_handoffs (challenge_id, session_id, code_challenge)
VALUES ($1, $2, $3)
