-- Finds an open handoff code by the digest of the code, with its source session, the methods
-- of the session and its user, in one statement with joins (PWL-7, STO-15). No row if the
-- code expired or a caller consumed it. No row if the session is past a limit or if the
-- user is deleted (SES-2, STO-19, STO-20).
-- Parameters: ? the secret digest, ? the time now, ? the time now, ? the time now.
-- Returns one row for each method of the session.
SELECT
    h.challenge_id, h.code_challenge,
    s.id, s.user_id, s.created_at, s.last_seen_at, s.idle_expires_at,
    s.absolute_expires_at, s.authenticated_at, s.assurance, s.fresh_assurance,
    s.classical, s.persistent, s.ip, s.user_agent,
    u.email, u.email_verified_at, u.name,
    m.method, m.strength, m.at AS method_at
FROM pqauth_challenges AS c
JOIN pqauth_handoffs AS h ON h.challenge_id = c.id
JOIN pqauth_sessions AS s ON s.id = h.session_id
JOIN pqauth_users AS u ON u.id = s.user_id
JOIN pqauth_principals AS pr ON pr.id = u.id
JOIN pqauth_session_methods AS m ON m.session_id = s.id
WHERE c.secret_digest = ?
    AND c.consumed_at IS NULL
    AND c.expires_at > ?
    AND s.idle_expires_at > ?
    AND s.absolute_expires_at > ?
    AND pr.deleted_at IS NULL
