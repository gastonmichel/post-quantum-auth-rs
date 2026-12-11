-- Deletes each known device of a user (SES-11).
-- Parameters: ? the user.
DELETE FROM pqauth_devices
WHERE user_id = ?
