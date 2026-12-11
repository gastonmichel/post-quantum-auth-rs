-- Deletes one session of a user. The methods go with it (STO-14).
-- Parameters: ? the user, ? the identifier of the session.
DELETE FROM pqauth_sessions
WHERE user_id = ? AND id = ?
