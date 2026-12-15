-- Locks the user row of a user that is not deleted, before a batch that deletes the
-- sessions of the user (PWL-7, SES-6, STO-3, STO-19, STO-20). An exchange of a handoff code
-- holds the same row with FOR SHARE (handoff_source_lock.sql). Thus the batch waits for the
-- exchange, and the DELETE that follows gets a new snapshot. It then also deletes the
-- session that the exchange wrote. A deleted user has no lock and no exchange. Each write of
-- a session does the same (session_create.sql, SES-11). A batch that changes a factor also
-- runs this statement, because it changes the challenges and the devices (TFA-4, TFA-5).
-- Parameters: $1 the user.
SELECT u.id
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = $1 AND pr.deleted_at IS NULL
FOR NO KEY UPDATE OF u
