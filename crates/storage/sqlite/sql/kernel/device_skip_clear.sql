-- Clears the "skip second factor until" time of one known device of a user (TFA-5).
-- Parameters: ? the user, ? the identifier of the device.
UPDATE pqauth_devices SET skip_second_factor_until = NULL
WHERE user_id = ? AND id = ? AND skip_second_factor_until IS NOT NULL
