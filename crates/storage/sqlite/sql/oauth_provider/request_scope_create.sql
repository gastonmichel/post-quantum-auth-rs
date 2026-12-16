-- Writes one scope of an authorization request (OAP-7, STO-11).
-- Parameters: ? the challenge, ? the scope.
INSERT INTO pqauth_oauth_authorization_request_scopes (challenge_id, scope)
VALUES (?, ?)
