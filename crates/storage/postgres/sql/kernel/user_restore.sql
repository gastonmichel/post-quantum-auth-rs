-- Clears the soft delete of a user (STO-19, CRD-10). The mark is on the principal (STO-20).
-- This statement reads a deleted user. Thus it is in the list of exceptions.
-- Parameters: $1 the identifier of the user.
UPDATE pqauth_principals SET deleted_at = NULL
WHERE id = $1 AND kind = 'user' AND deleted_at IS NOT NULL
