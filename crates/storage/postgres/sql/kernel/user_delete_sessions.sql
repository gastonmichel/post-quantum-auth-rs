-- Deletes each session of a user, in the batch of the soft delete (STO-19, CRD-10).
-- Parameters: $1 the user.
DELETE FROM pqauth_sessions
WHERE user_id = $1
