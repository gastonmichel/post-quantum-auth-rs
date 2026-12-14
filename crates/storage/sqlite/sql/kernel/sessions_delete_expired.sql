-- Deletes expired sessions, at most a limit of rows (STO-9, SES-2). A session is expired
-- at its idle limit or at its absolute limit. The cascade deletes its methods (STO-14).
-- The outer condition examines each row again, as the Postgres statement does.
-- Parameters: ? the time now four times, ? the maximum count of rows.
DELETE FROM pqauth_sessions
WHERE (idle_expires_at <= ? OR absolute_expires_at <= ?)
    AND id IN (
        SELECT id FROM pqauth_sessions
        WHERE idle_expires_at <= ? OR absolute_expires_at <= ?
        LIMIT ?
    )
