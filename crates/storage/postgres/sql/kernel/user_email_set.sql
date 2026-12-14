-- Writes the new address of a user as verified (CRD-6). The email change and the call of
-- set_email use it. The unique lowercase form refuses an address of a different user. The
-- statement changes no user whose principal is deleted (STO-19, STO-20).
-- Parameters: $1 the new address, $2 its lowercase form, $3 the time of the change, $4 the
-- user.
UPDATE pqauth_users
SET email = $1, email_normalized = $2, email_verified_at = $3, updated_at = $3
WHERE id = $4
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_users.id AND pr.deleted_at IS NULL
    )
