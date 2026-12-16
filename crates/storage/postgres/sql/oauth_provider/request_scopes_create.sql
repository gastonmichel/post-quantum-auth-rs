-- Writes the scopes of an authorization request, one row for each scope of the array (OAP-7,
-- STO-11).
-- Parameters: $1 the challenge, $2 the scopes.
INSERT INTO pqauth_oauth_authorization_request_scopes (challenge_id, scope)
SELECT $1, scope FROM unnest($2::text[]) AS given (scope)
