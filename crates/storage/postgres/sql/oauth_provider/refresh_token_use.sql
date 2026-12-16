-- Marks the first use of a refresh token (OAP-2, OAP-12, ARC-6). It changes no row if a client
-- used the token or if the token expired.
-- Parameters: $1 the digest of the token, $2 the grant, $3 the time now, $4 the root key version
-- of the successor.
UPDATE pqauth_oauth_refresh_tokens
SET used_at = $3, successor_key_version = $4
WHERE digest = $1 AND grant_id = $2 AND used_at IS NULL AND expires_at > $3
