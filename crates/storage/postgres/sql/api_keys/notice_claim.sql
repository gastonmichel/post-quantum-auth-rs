-- Writes the mark of the expiry notice for one expiry time (AKY-1, ARC-6). Only one caller
-- changes the row.
-- Parameters: $1 the key, $2 the expiry time, $3 the time now.
UPDATE pqauth_api_keys
SET expiry_notice_at = $3
WHERE id = $1 AND expires_at = $2 AND expiry_notice_at IS NULL
