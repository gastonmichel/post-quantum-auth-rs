-- Counts the unused recovery codes with one key version, for auth keys status (CRY-3, PLT-3).
-- The server never examines the MAC of a used code again. Thus a used code does not count.
-- The code of a deleted user counts until the purge.
-- Parameters: $1 the root key version of the MAC.
SELECT count(*) AS "codes!"
FROM pqauth_recovery_codes
WHERE mac_key_version = $1 AND used_at IS NULL
