-- Writes the scopes of a grant (OAP-12, STO-11).
-- Parameters: $1 the grant, $2 the scopes.
INSERT INTO pqauth_oauth_grant_scopes (grant_id, scope)
SELECT $1, scope FROM unnest($2::text[]) AS t (scope)
