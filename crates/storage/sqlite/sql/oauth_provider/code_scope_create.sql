-- Writes one scope of an authorization code (OAP-7, STO-11).
-- Parameters: ? the challenge, ? the scope.
INSERT INTO pqauth_oauth_authorization_code_scopes (challenge_id, scope)
VALUES (?, ?)
