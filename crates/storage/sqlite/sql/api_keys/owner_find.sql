-- Finds the kind of a principal that is not deleted (AKY-3, STO-19, STO-20).
-- Parameters: ? the principal.
SELECT kind FROM pqauth_principals WHERE id = ? AND deleted_at IS NULL
