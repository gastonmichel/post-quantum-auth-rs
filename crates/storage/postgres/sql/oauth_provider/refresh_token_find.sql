-- Finds a refresh token with its grant, one row for each scope (OAP-12, STO-15). The row comes
-- back also if the token expired, if a client used it or if the grant is revoked. A grant of a
-- deleted user gives no row (STO-19).
-- Parameters: $1 the digest of the token.
SELECT
    t.created_at AS token_created_at, t.expires_at, t.used_at, t.repeated_at,
    t.successor_key_version,
    g.id, g.user_id, g.client_id, g.resource_id, g.session_id, g.code_id,
    g.authenticated_at, g.created_at, g.revoked_at, s.scope AS "scope?"
FROM pqauth_oauth_refresh_tokens AS t
JOIN pqauth_oauth_grants AS g ON g.id = t.grant_id
JOIN pqauth_principals AS pr ON pr.id = g.user_id AND pr.deleted_at IS NULL
LEFT JOIN pqauth_oauth_grant_scopes AS s ON s.grant_id = g.id
WHERE t.digest = $1
ORDER BY s.scope COLLATE "C"
