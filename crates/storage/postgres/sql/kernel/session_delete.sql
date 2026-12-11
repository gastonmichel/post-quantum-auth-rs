-- Deletes one session of a user. The methods go with it (STO-14).
-- Parameters: $1 the user, $2 the identifier of the session.
DELETE FROM pqauth_sessions
WHERE user_id = $1 AND id = $2
