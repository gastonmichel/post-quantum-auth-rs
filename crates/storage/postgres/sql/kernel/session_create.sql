-- Writes a session and its methods in one statement (STO-2, STO-11).
-- A constraint violation aborts the statement, and no row stays (STO-3).
-- Parameters: $1 the identifier, $2 the user, $3 the token digest, $4 the time of
-- creation, $5 last_seen_at, $6 idle_expires_at, $7 absolute_expires_at,
-- $8 authenticated_at, $9 assurance, $10 fresh_assurance, $11 classical,
-- $12 persistent, $13 the client address as text, $14 the user agent,
-- $15 the methods, $16 their strengths, $17 their times.
WITH session AS (
    INSERT INTO pqauth_sessions (
        id, user_id, token_digest, created_at, last_seen_at, idle_expires_at,
        absolute_expires_at, authenticated_at, assurance, fresh_assurance,
        classical, persistent, ip, user_agent
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::text::inet, $14)
    RETURNING id
)
INSERT INTO pqauth_session_methods (session_id, method, strength, at)
SELECT session.id, m.method, m.strength, m.at
FROM session, unnest($15::text[], $16::text[], $17::timestamptz[]) AS m (method, strength, at)
