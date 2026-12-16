-- Deletes a batch of refresh tokens that expired (STO-9, OAP-12).
-- Parameters: ? the limit of the expiry, ? the maximum count.
DELETE FROM pqauth_oauth_refresh_tokens
WHERE digest IN (
    SELECT digest FROM pqauth_oauth_refresh_tokens WHERE expires_at <= ? ORDER BY expires_at LIMIT ?
)
