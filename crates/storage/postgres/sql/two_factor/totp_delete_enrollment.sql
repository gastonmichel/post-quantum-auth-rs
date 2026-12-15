-- Deletes the active TOTP factor of a user, if it is the given enrollment (TFA-8).
-- Parameters: $1 the user, $2 the enrollment.
DELETE FROM pqauth_totp WHERE user_id = $1 AND enrollment_id = $2 AND status = 'active'
