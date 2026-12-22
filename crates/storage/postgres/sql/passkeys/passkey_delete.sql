-- Deletes a passkey of a user that is not deleted (PKY-4, STO-19, STO-20). The transports go
-- with it (STO-14).
-- Parameters: $1 the passkey, $2 the user.
DELETE FROM pqauth_passkeys
WHERE id = $1 AND user_id = $2
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_passkeys.user_id AND pr.deleted_at IS NULL
    )
