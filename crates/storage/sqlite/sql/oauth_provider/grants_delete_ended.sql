-- Deletes a batch of grants that cannot issue a token again (STO-9, OAP-12). Such a grant was
-- revoked at the limit or earlier, or it is older than the limit and has no token.
-- Parameters: ? the limit of the time, ? the same time, ? the maximum count.
DELETE FROM pqauth_oauth_grants
WHERE id IN (
    SELECT g.id
    FROM pqauth_oauth_grants AS g
    WHERE g.created_at <= ?
        AND (
            g.revoked_at <= ?
            OR (
                NOT EXISTS (
                    SELECT 1 FROM pqauth_oauth_refresh_tokens AS r WHERE r.grant_id = g.id
                )
                AND NOT EXISTS (
                    SELECT 1 FROM pqauth_oauth_access_tokens AS a WHERE a.grant_id = g.id
                )
            )
        )
    LIMIT ?
)
