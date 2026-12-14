-- Records the last accepted time step of an active TOTP factor (TFA-3). The statement
-- changes the row only for the examined enrollment, if the step is later than the stored
-- step and the principal is not deleted. Thus the server accepts each step one time only
-- (STO-19).
-- Parameters: $1 the step, $2 the user, $3 the enrollment.
UPDATE pqauth_totp
SET last_step = $1
WHERE user_id = $2
    AND status = 'active'
    AND enrollment_id = $3
    AND (last_step IS NULL OR last_step < $1)
    AND user_id IN (SELECT id FROM pqauth_principals WHERE deleted_at IS NULL)
