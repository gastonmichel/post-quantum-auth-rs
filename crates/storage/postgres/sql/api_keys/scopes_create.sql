-- Writes the scopes of an API key, one row for each scope of the array (AKY-1, STO-11). The
-- batch writes the key row first, in the same transaction.
-- Parameters: $1 the key, $2 the scopes.
INSERT INTO pqauth_api_key_scopes (api_key_id, scope)
SELECT $1, scope FROM unnest($2::text[]) AS given (scope)
