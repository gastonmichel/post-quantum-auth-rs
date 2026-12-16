-- Marks the first use of a refresh token (OAP-2, OAP-12, ARC-6). It changes no row if a client
-- used the token or if the token expired.
-- Parameters: ? the time now, ? the root key version of the successor, ? the digest of the token,
-- ? the grant, ? the time now.
UPDATE pqauth_oauth_refresh_tokens
SET used_at = ?, successor_key_version = ?
WHERE digest = ? AND grant_id = ? AND used_at IS NULL AND expires_at > ?
