-- Writes a session and its methods in one statement (STO-2, STO-11).
-- A constraint violation aborts the statement, and no row stays (STO-3).
-- The insert writes no row if the principal of the user has the mark of a soft delete
-- (STO-19). The statement locks the principal row and then the user row with FOR SHARE. The
-- delete batch updates the principal row first. Each batch that deletes the sessions of the
-- user locks the user row first (user_sessions_lock.sql, SES-6, SES-11). Thus one of the two
-- waits for the other. An unknown user goes to the insert, and the foreign key refuses it
-- (STO-14).
-- Parameters: $1 the identifier, $2 the user, $3 the token digest, $4 the time of
-- creation, $5 last_seen_at, $6 idle_expires_at, $7 absolute_expires_at,
-- $8 authenticated_at, $9 assurance, $10 fresh_assurance, $11 classical,
-- $12 persistent, $13 the client address as text, $14 the user agent,
-- $15 the methods, $16 their strengths, $17 their times.
-- Returns the count of written sessions: 0 or 1.
WITH principal AS (
    SELECT pr.deleted_at IS NULL AS active
    FROM pqauth_principals AS pr
    JOIN pqauth_users AS u ON u.id = pr.id
    WHERE pr.id = $2
    FOR SHARE OF pr, u
),
session AS (
    INSERT INTO pqauth_sessions (
        id, user_id, token_digest, created_at, last_seen_at, idle_expires_at,
        absolute_expires_at, authenticated_at, assurance, fresh_assurance,
        classical, persistent, ip, user_agent
    )
    SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::text::inet, $14
    WHERE (SELECT active FROM principal) IS NOT FALSE
    RETURNING id
),
methods AS (
    INSERT INTO pqauth_session_methods (session_id, method, strength, at)
    SELECT session.id, m.method, m.strength, m.at
    FROM session, unnest($15::text[], $16::text[], $17::timestamptz[]) AS m (method, strength, at)
)
SELECT count(*) AS "written!" FROM session
