-- Finds an opaque access token that operates now, one row for each scope (OAP-12, STO-15). The
-- grant must not be revoked, its session must be valid, and its user must not be deleted
-- (STO-19). A token with no grant is of the client credentials grant.
-- Parameters: ? the digest of the token, ? the time now, ? the time now, ? the time now.
SELECT
    t.client_id, t.resource_id, t.created_at, t.expires_at,
    g.id AS "grant_id?", g.user_id AS "user_id?", g.session_id,
    g.authenticated_at AS "authenticated_at?", s.scope AS "scope?"
FROM pqauth_oauth_access_tokens AS t
LEFT JOIN pqauth_oauth_grants AS g ON g.id = t.grant_id
LEFT JOIN pqauth_principals AS pr ON pr.id = g.user_id
LEFT JOIN pqauth_sessions AS e ON e.id = g.session_id
LEFT JOIN pqauth_oauth_access_token_scopes AS s ON s.token_digest = t.digest
WHERE t.digest = ? AND t.expires_at > ?
    AND (
        t.grant_id IS NULL
        OR (
            g.revoked_at IS NULL
            AND pr.deleted_at IS NULL
            AND (
                g.session_id IS NULL
                OR (e.idle_expires_at > ? AND e.absolute_expires_at > ?)
            )
        )
    )
ORDER BY s.scope
