-- Lists the live sessions of a user that is not deleted, each with its methods,
-- in one statement with a join (STO-15, STO-19, STO-20). One row for each method, and one
-- row with null method columns for a session with no method.
-- Parameters: $1 the user, $2 the time now.
SELECT
    s.id, s.user_id, s.created_at, s.last_seen_at, s.idle_expires_at,
    s.absolute_expires_at, s.authenticated_at, s.assurance, s.fresh_assurance,
    s.classical, s.persistent, host(s.ip) AS "ip?", s.user_agent,
    m.method AS "method?", m.strength AS "strength?", m.at AS "method_at?"
FROM pqauth_sessions AS s
JOIN pqauth_users AS u ON u.id = s.user_id
JOIN pqauth_principals AS pr ON pr.id = u.id
LEFT JOIN pqauth_session_methods AS m ON m.session_id = s.id
WHERE s.user_id = $1
    AND pr.deleted_at IS NULL
    AND s.idle_expires_at > $2
    AND s.absolute_expires_at > $2
ORDER BY s.id, m.method
