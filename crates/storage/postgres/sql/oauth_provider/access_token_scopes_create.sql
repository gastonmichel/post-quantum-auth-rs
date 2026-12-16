-- Writes the scopes of an opaque access token (OAP-12, STO-11).
-- Parameters: $1 the digest of the token, $2 the scopes.
INSERT INTO pqauth_oauth_access_token_scopes (token_digest, scope)
SELECT $1, scope FROM unnest($2::text[]) AS t (scope)
