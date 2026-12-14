-- Purges a user that was deleted before a time: deletes its principal (STO-9, STO-19,
-- STO-20). The maintenance call uses this statement. Thus a user that the application
-- restored and deleted again after the list stays until its own retention time ends.
-- The foreign keys delete each row that the user owns, and they set each actor column
-- to null (STO-14). A foreign key with ON DELETE RESTRICT aborts the statement, and no
-- row changes.
-- This statement reads a deleted user. Thus it is in the list of exceptions.
-- Parameters: $1 the identifier of the user, $2 the time.
DELETE FROM pqauth_principals
WHERE id = $1 AND kind = 'user' AND deleted_at < $2
