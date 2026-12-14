-- Makes a pending TOTP factor active (TFA-3). The statement changes the row only if the
-- factor is pending, is the examined enrollment, and was created after the limit. Thus an
-- expired factor and a newer enrollment stay pending.
-- Parameters: $1 the step of the confirmation code, $2 confirmed_at, $3 the user,
-- $4 the limit, $5 the enrollment.
UPDATE pqauth_totp
SET status = 'active', last_step = $1, confirmed_at = $2
WHERE user_id = $3 AND status = 'pending' AND created_at > $4 AND enrollment_id = $5
