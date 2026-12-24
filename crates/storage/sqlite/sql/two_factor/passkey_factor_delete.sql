-- Deletes the choice of a user whose principal is not deleted to use a passkey as a second
-- factor (PKY-12, STO-19, STO-20). The passkeys stay. The guard of the batch is false when the
-- statement changes no row.
-- Parameters: ? the user.
DELETE FROM pqauth_passkey_factors
WHERE user_id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_passkey_factors.user_id AND pr.deleted_at IS NULL
    )
