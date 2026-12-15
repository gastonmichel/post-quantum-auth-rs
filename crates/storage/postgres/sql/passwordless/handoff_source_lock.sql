-- Locks the source session of a handoff, only if it is valid (PWL-7, SES-2, STO-19, STO-20).
-- The batches of replace_handoff and exchange_handoff run it first, and also the batch of
-- complete_step_up (SES-5). The lock of the session puts the batches of one session in a
-- sequence. The FOR SHARE locks of the principal and of the user row make a deletion of the
-- user, and a revocation of each session of the user, wait for this batch
-- (user_sessions_lock.sql). If one of these came first, this statement waits, and then it
-- gives no row.
-- Parameters: $1 the session, $2 the user, $3 the time now.
SELECT s.id
FROM pqauth_principals AS pr
JOIN pqauth_users AS u ON u.id = pr.id
JOIN pqauth_sessions AS s ON s.user_id = u.id
WHERE pr.id = $2
    AND pr.deleted_at IS NULL
    AND s.id = $1
    AND s.idle_expires_at > $3
    AND s.absolute_expires_at > $3
FOR SHARE OF pr, u FOR NO KEY UPDATE OF s
