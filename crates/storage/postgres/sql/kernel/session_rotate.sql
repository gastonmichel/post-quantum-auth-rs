-- Replaces the token digest of a session and applies a rotation, in one statement (SES-3).
-- The update is conditional on the old digest. The method row is written only if the
-- update found the session. A method that the session has gets the new strength and time.
-- Parameters: $1 the identifier, $2 the old digest, $3 the new digest,
-- $4 authenticated_at, $5 assurance, $6 fresh_assurance, $7 classical,
-- $8 the method (null for no method), $9 its strength, $10 its time.
-- Returns the count of rotated sessions: 0 or 1.
WITH rotated AS (
    UPDATE pqauth_sessions
    SET token_digest = $3,
        authenticated_at = $4,
        assurance = $5,
        fresh_assurance = $6,
        classical = $7
    WHERE id = $1 AND token_digest = $2
    RETURNING id
),
method AS (
    INSERT INTO pqauth_session_methods (session_id, method, strength, at)
    SELECT rotated.id, $8, $9, $10
    FROM rotated
    WHERE $8::text IS NOT NULL
    ON CONFLICT (session_id, method)
    DO UPDATE SET strength = excluded.strength, at = excluded.at
)
SELECT count(*) AS "rotated!" FROM rotated
