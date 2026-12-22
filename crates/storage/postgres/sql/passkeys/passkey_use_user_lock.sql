-- Locks the principal of the user of a passkey, if the user is not deleted (PKY-4, STO-19,
-- STO-20). The batch of record_passkey_use runs it first, before passkey_use_lock.sql. Thus a
-- deletion of the user waits for the batch, and a deleted user keeps its passkey. The principal
-- comes before the passkey in the sequence of the locks, as in the batch of create_passkey.
-- Parameters: $1 the passkey.
SELECT 1 AS "user!"
FROM pqauth_principals AS pr
WHERE pr.id = (SELECT p.user_id FROM pqauth_passkeys AS p WHERE p.id = $1)
    AND pr.deleted_at IS NULL
FOR SHARE OF pr
