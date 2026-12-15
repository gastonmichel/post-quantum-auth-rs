-- Records the last accepted time step of an active TOTP factor (TFA-3). The statement
-- changes the row only for the examined enrollment, if the step is later than the stored
-- step and the principal is not deleted. Thus the server accepts each step one time only
-- (STO-19). It writes the secret again, sealed under the current key (CRY-3). A secret
-- under a newer key version stays. Thus an old instance cannot undo a rotation.
-- Parameters: ? the step, ? the key version of the sealed secret, ? the sealed secret,
-- ? its key version, ? the user, ? the enrollment, ? the step.
UPDATE pqauth_totp
SET last_step = ?,
    secret = CASE WHEN sealed_key_version <= ? THEN ? ELSE secret END,
    sealed_key_version = max(sealed_key_version, ?)
WHERE user_id = ?
    AND status = 'active'
    AND enrollment_id = ?
    AND (last_step IS NULL OR last_step < ?)
    AND user_id IN (SELECT id FROM pqauth_principals WHERE deleted_at IS NULL)
