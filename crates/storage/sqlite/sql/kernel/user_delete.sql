-- Marks a user as deleted (STO-19, CRD-10). The soft delete is on the principal (STO-20).
-- The same batch then deletes the sessions and the known devices of the user.
-- Parameters: ? the time of the deletion, ? the identifier of the user.
UPDATE pqauth_principals SET deleted_at = ?
WHERE id = ? AND kind = 'user' AND deleted_at IS NULL
