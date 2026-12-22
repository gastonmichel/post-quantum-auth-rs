-- Writes the name of a passkey of a user that is not deleted (PKY-4, STO-19, STO-20).
-- Parameters: ? the name, ? the passkey, ? the user.
UPDATE pqauth_passkeys SET name = ?
WHERE id = ? AND user_id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_passkeys.user_id AND pr.deleted_at IS NULL
    )
