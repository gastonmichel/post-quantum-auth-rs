-- The fixture of the conformance suite: reads each column of the recovery codes of a user
-- (TFA-4).
-- Parameters: ? the user.
SELECT id, mac_key_version, mac, created_at, used_at
FROM pqauth_recovery_codes
WHERE user_id = ?
ORDER BY id
