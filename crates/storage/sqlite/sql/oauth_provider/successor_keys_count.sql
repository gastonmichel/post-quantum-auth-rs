-- Counts the refresh tokens whose successor the server can derive again with a root key version
-- (CRY-3, OAP-12).
-- Parameters: ? the root key version, ? the first use must be after this time.
SELECT count(*) AS "count!: i64"
FROM pqauth_oauth_refresh_tokens
WHERE successor_key_version = ? AND used_at > ?
