-- Deletes a batch of refresh tokens that expired (STO-9, OAP-12).
-- Parameters: $1 the limit of the expiry, $2 the maximum count.
DELETE FROM pqauth_oauth_refresh_tokens
WHERE digest IN (
    SELECT digest
    FROM pqauth_oauth_refresh_tokens
    WHERE expires_at <= $1
    ORDER BY expires_at
    LIMIT $2
    FOR UPDATE SKIP LOCKED
)
