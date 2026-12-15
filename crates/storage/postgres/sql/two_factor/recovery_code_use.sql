-- Uses a recovery code (TFA-4). The statement changes the row only if the code is not used
-- and the principal is not deleted. Thus two requests cannot both use one code (STO-19).
-- Parameters: $1 used_at, $2 the user, $3 the key version of the MAC, $4 the MAC.
UPDATE pqauth_recovery_codes
SET used_at = $1
WHERE user_id = $2
    AND mac_key_version = $3
    AND mac = $4
    AND used_at IS NULL
    AND user_id IN (SELECT id FROM pqauth_principals WHERE deleted_at IS NULL)
