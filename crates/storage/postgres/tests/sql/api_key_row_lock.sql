-- Locks the row of an API key, as the batch of update_api_key does (AKY-1).
-- Parameters: $1 the key.
SELECT id FROM pqauth_api_keys WHERE id = $1 FOR NO KEY UPDATE
