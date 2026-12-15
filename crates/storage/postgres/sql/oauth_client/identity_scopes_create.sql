-- Writes the scopes of an identity, one row for each scope of the array (OAC-6, STO-11).
-- Parameters: $1 the identity, $2 the scopes.
INSERT INTO pqauth_identity_scopes (identity_id, scope)
SELECT $1, scope FROM unnest($2::text[]) AS granted (scope)
