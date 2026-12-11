-- Deletes one known device of a user (SES-10).
-- Parameters: ? the user, ? the identifier of the device.
DELETE FROM pqauth_devices
WHERE user_id = ? AND id = ?
