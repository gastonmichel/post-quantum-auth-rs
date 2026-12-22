-- Writes the name of a passkey of a user that is not deleted (PKY-4, STO-19, STO-20).
-- Parameters: $1 the name, $2 the passkey, $3 the user.
UPDATE pqauth_passkeys SET name = $1
WHERE id = $2 AND user_id = $3
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_passkeys.user_id AND pr.deleted_at IS NULL
    )
