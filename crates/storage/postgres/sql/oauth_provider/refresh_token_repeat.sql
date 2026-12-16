-- Marks the one repeated request of a refresh token in the grace window (OAP-2, OAP-12, ARC-6).
-- It changes no row if the window ended, after a repeated request, or if a client used the
-- successor, or if the successor expired.
-- Parameters: $1 the digest of the token, $2 the grant, $3 the time now, $4 the first use must be
-- after this time, $5 the digest of the successor.
UPDATE pqauth_oauth_refresh_tokens
SET repeated_at = $3
WHERE digest = $1 AND grant_id = $2 AND used_at > $4 AND repeated_at IS NULL
    AND EXISTS (
        SELECT 1 FROM pqauth_oauth_refresh_tokens AS n
        WHERE n.digest = $5 AND n.grant_id = $2 AND n.used_at IS NULL AND n.expires_at > $3
    )
