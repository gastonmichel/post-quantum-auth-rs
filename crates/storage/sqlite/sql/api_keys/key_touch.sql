-- Writes the last use of an API key, one time in an interval (AKY-1).
-- Parameters: ? the time now, ? the key, ? the latest time of an old last use.
UPDATE pqauth_api_keys
SET last_used_at = ?
WHERE id = ? AND (last_used_at IS NULL OR last_used_at <= ?)
