-- Writes the scopes of a resource, one row for each scope of the array (OAP-11, STO-11).
-- Parameters: $1 the resource, $2 the scopes.
INSERT INTO pqauth_oauth_resource_scopes (resource_id, scope)
SELECT $1, scope FROM unnest($2::text[]) AS given (scope)
