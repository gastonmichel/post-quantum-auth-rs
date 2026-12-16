-- Marks the one repeated request of a refresh token in the grace window (OAP-2, OAP-12, ARC-6).
-- It changes no row if the window ended, after a repeated request, or if a client used the
-- successor, or if the successor expired.
-- Parameters: ? the time now, ? the digest of the token, ? the grant, ? the first use must be
-- after this time, ? the digest of the successor, ? the grant, ? the time now.
UPDATE pqauth_oauth_refresh_tokens
SET repeated_at = ?
WHERE digest = ? AND grant_id = ? AND used_at > ? AND repeated_at IS NULL
    AND EXISTS (
        SELECT 1 FROM pqauth_oauth_refresh_tokens AS n
        WHERE n.digest = ? AND n.grant_id = ? AND n.used_at IS NULL AND n.expires_at > ?
    )
