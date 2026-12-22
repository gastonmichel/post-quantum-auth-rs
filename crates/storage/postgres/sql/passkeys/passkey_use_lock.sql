-- Locks a passkey of a user that is not deleted (PKY-4, STO-19, STO-20). The batch of
-- record_passkey_use runs it first. Thus two uses of one passkey run one after the other.
-- Parameters: $1 the passkey.
SELECT 1 AS "passkey!"
FROM pqauth_passkeys AS p
JOIN pqauth_principals AS pr ON pr.id = p.user_id
WHERE p.id = $1 AND pr.deleted_at IS NULL
FOR NO KEY UPDATE OF p
