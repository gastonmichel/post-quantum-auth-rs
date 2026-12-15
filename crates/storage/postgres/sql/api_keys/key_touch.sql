-- Writes the last use of an API key, one time in an interval (AKY-1).
-- Parameters: $1 the key, $2 the time now, $3 the latest time of an old last use.
UPDATE pqauth_api_keys
SET last_used_at = $2
WHERE id = $1 AND (last_used_at IS NULL OR last_used_at <= $3)
