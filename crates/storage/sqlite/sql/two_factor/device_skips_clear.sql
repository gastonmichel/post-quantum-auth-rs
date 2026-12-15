-- Clears the "skip second factor until" time of each known device of a user, in the batch of
-- a change of a factor (TFA-5, STO-3). The devices stay known.
-- Parameters: ? the user.
UPDATE pqauth_devices SET skip_second_factor_until = NULL
WHERE user_id = ? AND skip_second_factor_until IS NOT NULL
