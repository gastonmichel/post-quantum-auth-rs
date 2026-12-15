-- Uses a recovery code (TFA-4). The statement changes the row only if the code is not used
-- and the principal is not deleted. Thus two requests cannot both use one code (STO-19).
-- Parameters: ? used_at, ? the user, ? the key version of the MAC, ? the MAC.
UPDATE pqauth_recovery_codes
SET used_at = ?
WHERE user_id = ?
    AND mac_key_version = ?
    AND mac = ?
    AND used_at IS NULL
    AND user_id IN (SELECT id FROM pqauth_principals WHERE deleted_at IS NULL)
