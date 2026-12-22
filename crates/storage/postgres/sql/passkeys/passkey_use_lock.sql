-- Locks a passkey (PKY-4). The batch of record_passkey_use runs it after
-- passkey_use_user_lock.sql, which locks the principal of the user. Thus two uses of one
-- passkey run one after the other.
-- Parameters: $1 the passkey.
SELECT 1 AS "passkey!"
FROM pqauth_passkeys
WHERE id = $1
FOR NO KEY UPDATE
