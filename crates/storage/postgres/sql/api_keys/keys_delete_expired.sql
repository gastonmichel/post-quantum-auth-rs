-- Deletes API keys that expired a long time ago, at most a limit of rows (AKY-1, STO-9). The
-- cascade deletes their scopes (STO-14). The outer condition examines each row again.
-- Parameters: $1 the latest expiry time, $2 the maximum count of rows.
DELETE FROM pqauth_api_keys
WHERE expires_at <= $1
    AND id IN (SELECT id FROM pqauth_api_keys WHERE expires_at <= $1 LIMIT $2)
