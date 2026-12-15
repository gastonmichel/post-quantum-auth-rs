-- Writes one scope of an authorization request (OAC-6, STO-11). The batch of create_flow
-- runs it for each scope, after the flow row.
-- Parameters: ? the challenge, ? the scope.
INSERT INTO pqauth_oauth_state_scopes (challenge_id, scope) VALUES (?, ?)
