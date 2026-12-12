-- Finds the session of a token digest and its user in one statement with joins (STO-15).
-- No row if the session is past a limit or if the user is deleted (SES-2, STO-19).
-- The deleted_at column is on the principal of the user (STO-20).
-- Parameters: ? the token digest, ? the time now, ? the time now.
SELECT
    s.id, s.user_id, s.created_at, s.last_seen_at, s.idle_expires_at,
    s.absolute_expires_at, s.authenticated_at, s.assurance, s.fresh_assurance,
    s.classical, s.persistent, s.ip, s.user_agent,
    u.email, u.email_verified_at, u.name
FROM pqauth_sessions AS s
JOIN pqauth_users AS u ON u.id = s.user_id
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE s.token_digest = ?
    AND s.idle_expires_at > ?
    AND s.absolute_expires_at > ?
    AND pr.deleted_at IS NULL
