-- Marks the address of a user as verified, when the address of the user is still the
-- address of the challenge (PWL-1, PWL-3). The statement keeps an earlier time, and it
-- changes no user whose principal is deleted (STO-19, STO-20). An address that is already
-- verified counts as one row.
-- Parameters: ? the time of the verification, ? the user, ? the lowercase form of the
-- address of the challenge.
UPDATE pqauth_users
SET email_verified_at = COALESCE(email_verified_at, ?)
WHERE id = ?
    AND email_normalized = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_users.id AND pr.deleted_at IS NULL
    )
