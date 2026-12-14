-- Makes a pending TOTP factor active (TFA-3). The statement changes the row only if the
-- factor is pending, is the examined enrollment, and was created after the limit. Thus an
-- expired factor and a newer enrollment stay pending. It writes the secret again, sealed
-- under the current key (CRY-3).
-- Parameters: ? the step of the confirmation code, ? confirmed_at, ? the sealed secret,
-- ? its key version, ? the user, ? the limit, ? the enrollment.
UPDATE pqauth_totp
SET status = 'active', last_step = ?, confirmed_at = ?, secret = ?, sealed_key_version = ?
WHERE user_id = ? AND status = 'pending' AND created_at > ? AND enrollment_id = ?
