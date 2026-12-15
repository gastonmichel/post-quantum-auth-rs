-- Marks each second-factor challenge of a user, so that its sign-in can set no skip (TFA-5).
-- The batch of each change of a factor runs it after the change, and before
-- device_skips_clear.sql. Thus a sign-in with the old factor cannot set a skip after the
-- change (STO-3).
-- Parameters: $1 the user.
UPDATE pqauth_challenges SET skip_refused = true
WHERE user_id = $1 AND purpose = 'sign_in_pending' AND NOT skip_refused
