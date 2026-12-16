-- Writes or removes the name of a user who is not deleted (ADM-1, STO-19, STO-20).
-- Parameters: ? the name or null, ? the time of the change, ? the user.
UPDATE pqauth_users
SET name = ?, updated_at = ?
WHERE id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_users.id AND pr.deleted_at IS NULL
    )
