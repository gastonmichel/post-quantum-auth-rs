-- Writes the new address of a user as verified (CRD-6). The email change and the call of
-- set_email use it. The unique lowercase form refuses an address of a different user. The
-- statement changes no user whose principal is deleted (STO-19, STO-20).
-- Parameters: ? the new address, ? its lowercase form, ? the time of the change, ? the
-- time of the change again, ? the user.
UPDATE pqauth_users
SET email = ?, email_normalized = ?, email_verified_at = ?, updated_at = ?
WHERE id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_users.id AND pr.deleted_at IS NULL
    )
