-- Deletes each scope of an API key (AKY-1). The batch of update_api_key changes the key row
-- first, and then it writes the new scopes.
-- Parameters: $1 the key.
DELETE FROM pqauth_api_key_scopes WHERE api_key_id = $1
