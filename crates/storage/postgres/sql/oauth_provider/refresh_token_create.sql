-- Writes a refresh token that no client used (OAP-12, CRY-5).
-- Parameters: $1 the digest, $2 the grant, $3 the time now, $4 the expiry.
INSERT INTO pqauth_oauth_refresh_tokens (digest, grant_id, created_at, expires_at)
VALUES ($1, $2, $3, $4)
