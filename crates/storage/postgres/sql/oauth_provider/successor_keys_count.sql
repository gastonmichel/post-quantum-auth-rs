-- Counts the refresh tokens whose successor the server can derive again with a root key version
-- (CRY-3, OAP-12).
-- Parameters: $1 the root key version, $2 the first use must be after this time.
SELECT count(*) AS "count!"
FROM pqauth_oauth_refresh_tokens
WHERE successor_key_version = $1 AND used_at > $2
