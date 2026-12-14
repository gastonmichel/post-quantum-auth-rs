-- Deletes each known device of a user, in the batch of the soft delete (STO-19, CRD-10).
-- Parameters: $1 the user.
DELETE FROM pqauth_devices
WHERE user_id = $1
