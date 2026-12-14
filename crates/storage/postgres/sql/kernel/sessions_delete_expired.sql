-- Deletes expired sessions, at most a limit of rows (STO-9, SES-2). A session is expired
-- at its idle limit or at its absolute limit. The cascade deletes its methods (STO-14).
-- The outer condition examines each row again. Thus a session that a touch extended
-- after the inner select stays.
-- Parameters: $1 the time now, $2 the maximum count of rows.
DELETE FROM pqauth_sessions
WHERE (idle_expires_at <= $1 OR absolute_expires_at <= $1)
    AND id IN (
        SELECT id FROM pqauth_sessions
        WHERE idle_expires_at <= $1 OR absolute_expires_at <= $1
        LIMIT $2
    )
