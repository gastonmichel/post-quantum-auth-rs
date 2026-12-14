-- Clears the soft delete of a user (STO-19, CRD-10). The mark is on the principal (STO-20).
-- This statement reads a deleted user. Thus it is in the list of exceptions.
-- Parameters: ? the identifier of the user.
UPDATE pqauth_principals SET deleted_at = NULL
WHERE id = ? AND kind = 'user' AND deleted_at IS NOT NULL
