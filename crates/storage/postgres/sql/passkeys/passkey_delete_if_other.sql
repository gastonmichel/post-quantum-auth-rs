-- Deletes a passkey of a user that is not deleted, only if the user has a different ML-DSA
-- passkey (PKY-10, STO-19, STO-20). Thus the last passkey that can sign in stays. The batch
-- runs passkey_delete_user_lock.sql first. Thus two deletions for one user run one after the
-- other, and the second one sees the result of the first one. The transports go with the passkey (STO-14).
-- Parameters: $1 the passkey, $2 the user.
DELETE FROM pqauth_passkeys
WHERE id = $1 AND user_id = $2
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_passkeys.user_id AND pr.deleted_at IS NULL
    )
    AND EXISTS (
        SELECT 1 FROM pqauth_passkeys AS other
        WHERE other.user_id = pqauth_passkeys.user_id
            AND other.id <> pqauth_passkeys.id
            AND other.algorithm IN (-49, -50, -48)
    )
