-- Records the last accepted time step of an active TOTP factor (TFA-3). The statement
-- changes the row only for the examined enrollment, if the step is later than the stored
-- step and the principal is not deleted. Thus the server accepts each step one time only
-- (STO-19).
-- Parameters: ? the step, ? the user, ? the enrollment, ? the step.
UPDATE pqauth_totp
SET last_step = ?
WHERE user_id = ?
    AND status = 'active'
    AND enrollment_id = ?
    AND (last_step IS NULL OR last_step < ?)
    AND user_id IN (SELECT id FROM pqauth_principals WHERE deleted_at IS NULL)
