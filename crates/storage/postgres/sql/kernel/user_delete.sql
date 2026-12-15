-- Marks a user as deleted (STO-3, STO-19, CRD-10). The soft delete is on the principal
-- (STO-20). The batch of delete_user runs this update first, and then
-- challenges_deny_user.sql, user_delete_sessions.sql and user_delete_devices.sql, in one
-- transaction. The update waits for each session or device write that locked the principal
-- row. Each later statement gets a new snapshot. Thus it also deletes the rows of these
-- writes.
-- The statement then locks the user row, as each other batch that changes a challenge or a
-- session of the user does (user_sessions_lock.sql). Thus the deletion and such a batch do
-- not wait for each other in a cycle. The principal row comes first, because an exchange of
-- a handoff code locks the two rows in this sequence (handoff_source_lock.sql).
-- Parameters: $1 the identifier of the user, $2 the time of the deletion.
-- Returns the identifier of the user, or no row if no user that is not deleted exists.
WITH marked AS (
    UPDATE pqauth_principals SET deleted_at = $2
    WHERE id = $1 AND kind = 'user' AND deleted_at IS NULL
    RETURNING id
)
SELECT u.id
FROM marked
JOIN pqauth_users AS u ON u.id = marked.id
FOR NO KEY UPDATE OF u
