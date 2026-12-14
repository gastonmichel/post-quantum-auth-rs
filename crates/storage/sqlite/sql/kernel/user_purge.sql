-- Purges a deleted user: deletes its principal (STO-19, STO-20). The foreign keys delete
-- each row that the user owns, and they set each actor column to null (STO-14). A
-- foreign key with ON DELETE RESTRICT aborts the statement, and no row changes.
-- This statement reads a deleted user. Thus it is in the list of exceptions.
-- Parameters: ? the identifier of the user.
DELETE FROM pqauth_principals
WHERE id = ? AND kind = 'user' AND deleted_at IS NOT NULL
