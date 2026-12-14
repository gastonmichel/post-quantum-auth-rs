-- Marks the address of a user as verified (CRD-4, SES-11). The statement keeps an earlier
-- time, and it changes no user whose principal is deleted (STO-19, STO-20).
-- Parameters: $1 the time of the verification, $2 the user.
UPDATE pqauth_users
SET email_verified_at = $1
WHERE id = $2
    AND email_verified_at IS NULL
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_users.id AND pr.deleted_at IS NULL
    )
