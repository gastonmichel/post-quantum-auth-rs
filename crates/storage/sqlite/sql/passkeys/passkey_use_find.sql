-- Finds a passkey of a user that is not deleted (PKY-4, STO-19, STO-20). The batch of
-- record_passkey_use runs it first.
-- Parameters: ? the passkey.
SELECT 1 AS "passkey!: i64"
FROM pqauth_passkeys AS p
JOIN pqauth_principals AS pr ON pr.id = p.user_id
WHERE p.id = ? AND pr.deleted_at IS NULL
