-- Deletes the active TOTP factor of a user, if it is the given enrollment (TFA-8).
-- Parameters: ? the user, ? the enrollment.
DELETE FROM pqauth_totp WHERE user_id = ? AND enrollment_id = ? AND status = 'active'
