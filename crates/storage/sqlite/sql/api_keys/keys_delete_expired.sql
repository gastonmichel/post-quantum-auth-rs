-- Deletes API keys that expired a long time ago, at most a limit of rows (AKY-1, STO-9). The
-- cascade deletes their scopes (STO-14). The outer condition examines each row again, as the
-- Postgres statement does.
-- Parameters: ? the latest expiry time two times, ? the maximum count of rows.
DELETE FROM pqauth_api_keys
WHERE expires_at <= ?
    AND id IN (SELECT id FROM pqauth_api_keys WHERE expires_at <= ? LIMIT ?)
