-- Deletes each session of a user, but not the exception (STO-14).
-- Parameters: ? the user, ? the session to keep (null to delete all), ? the same session.
-- Returns the identifier of each deleted session.
DELETE FROM pqauth_sessions
WHERE user_id = ? AND (? IS NULL OR id <> ?)
RETURNING id
