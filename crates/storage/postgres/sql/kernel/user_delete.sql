-- Marks a user as deleted (STO-3, STO-19, CRD-10). The soft delete is on the principal
-- (STO-20). The batch of delete_user runs this update first, and then
-- user_delete_sessions.sql and user_delete_devices.sql, in one transaction. The update
-- waits for each session or device write that locked the principal row. Each later
-- statement gets a new snapshot. Thus it also deletes the rows of these writes.
-- Parameters: $1 the identifier of the user, $2 the time of the deletion.
-- Returns the identifier of the user, or no row if no user that is not deleted exists.
UPDATE pqauth_principals SET deleted_at = $2
WHERE id = $1 AND kind = 'user' AND deleted_at IS NULL
RETURNING id
