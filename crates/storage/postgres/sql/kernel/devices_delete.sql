-- Deletes each known device of a user (SES-11).
-- Parameters: $1 the user.
DELETE FROM pqauth_devices
WHERE user_id = $1
