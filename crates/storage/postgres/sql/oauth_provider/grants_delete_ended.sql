-- Deletes a batch of grants that cannot issue a token again (STO-9, OAP-12). Such a grant was
-- revoked at the limit or earlier, or it is older than the limit and has no token.
-- Parameters: $1 the limit of the time, $2 the maximum count.
DELETE FROM pqauth_oauth_grants
WHERE id IN (
    SELECT g.id
    FROM pqauth_oauth_grants AS g
    WHERE g.created_at <= $1
        AND (
            g.revoked_at <= $1
            OR (
                NOT EXISTS (
                    SELECT 1 FROM pqauth_oauth_refresh_tokens AS r WHERE r.grant_id = g.id
                )
                AND NOT EXISTS (
                    SELECT 1 FROM pqauth_oauth_access_tokens AS a WHERE a.grant_id = g.id
                )
            )
        )
    LIMIT $2
    FOR UPDATE SKIP LOCKED
)
