-- Finds the session of a token digest and its user, with one join (STO-15).
-- No row if the session is past a limit or if the user is deleted (SES-2, STO-19).
-- Parameters: $1 the token digest, $2 the time now.
SELECT
    s.id, s.user_id, s.created_at, s.last_seen_at, s.idle_expires_at,
    s.absolute_expires_at, s.authenticated_at, s.assurance, s.fresh_assurance,
    s.classical, s.persistent, host(s.ip) AS "ip?", s.user_agent,
    u.email, u.email_verified_at, u.name
FROM pqauth_sessions AS s
JOIN pqauth_users AS u ON u.id = s.user_id
WHERE s.token_digest = $1
    AND s.idle_expires_at > $2
    AND s.absolute_expires_at > $2
    AND u.deleted_at IS NULL
