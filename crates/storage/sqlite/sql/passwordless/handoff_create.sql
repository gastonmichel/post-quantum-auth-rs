-- Writes the flow row of a handoff code, after its challenge row (PWL-7, STO-12).
-- Parameters: ? the challenge, ? the source session, ? the PKCE challenge.
INSERT INTO pqauth_handoffs (challenge_id, session_id, code_challenge)
VALUES (?, ?, ?)
