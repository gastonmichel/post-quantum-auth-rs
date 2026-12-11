-- Deletes one known device of a user (SES-10).
-- Parameters: $1 the user, $2 the identifier of the device.
DELETE FROM pqauth_devices
WHERE user_id = $1 AND id = $2
