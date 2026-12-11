-- Deletes each session of a user, but not the exception (STO-14).
-- Parameters: $1 the user, $2 the session to keep (null to delete all).
-- Returns the identifier of each deleted session.
DELETE FROM pqauth_sessions
WHERE user_id = $1 AND ($2::uuid IS NULL OR id <> $2)
RETURNING id
