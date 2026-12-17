-- Writes a refresh token that no client used (OAP-12, CRY-5).
-- Parameters: ? the digest, ? the grant, ? the time now, ? the expiry.
INSERT INTO pqauth_oauth_refresh_tokens (digest, grant_id, created_at, expires_at)
VALUES (?, ?, ?, ?)
