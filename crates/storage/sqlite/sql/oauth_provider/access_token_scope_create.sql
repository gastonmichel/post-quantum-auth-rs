-- Writes one scope of an opaque access token (OAP-12, STO-11).
-- Parameters: ? the digest of the token, ? the scope.
INSERT INTO pqauth_oauth_access_token_scopes (token_digest, scope) VALUES (?, ?)
