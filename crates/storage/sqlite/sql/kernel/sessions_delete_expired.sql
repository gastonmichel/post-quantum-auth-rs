-- Deletes expired sessions, at most a limit of rows (STO-9, SES-2). A session is expired
-- at its idle limit or at its absolute limit. The cascade deletes its methods (STO-14).
-- Parameters: ? the time now, ? the same time, ? the maximum count of rows.
DELETE FROM pqauth_sessions
WHERE id IN (
    SELECT id FROM pqauth_sessions
    WHERE idle_expires_at <= ? OR absolute_expires_at <= ?
    LIMIT ?
)
