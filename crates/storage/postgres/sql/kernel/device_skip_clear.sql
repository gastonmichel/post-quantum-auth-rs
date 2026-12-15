-- Clears the "skip second factor until" time of one known device of a user (TFA-5).
-- Parameters: $1 the user, $2 the identifier of the device.
UPDATE pqauth_devices SET skip_second_factor_until = NULL
WHERE user_id = $1 AND id = $2 AND skip_second_factor_until IS NOT NULL
