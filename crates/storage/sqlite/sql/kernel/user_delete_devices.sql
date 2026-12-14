-- Deletes each known device of a user, in the batch of the soft delete (STO-19, CRD-10).
-- Parameters: ? the user.
DELETE FROM pqauth_devices
WHERE user_id = ?
