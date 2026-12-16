-- Writes the scopes of a client, one row for each scope of the array (OAP-11, STO-11).
-- Parameters: $1 the client, $2 the scopes.
INSERT INTO pqauth_oauth_client_scopes (client_id, scope)
SELECT $1, scope FROM unnest($2::text[]) AS given (scope)
