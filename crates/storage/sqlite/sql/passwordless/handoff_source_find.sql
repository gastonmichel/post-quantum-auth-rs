-- Finds the source session of a handoff, only if it is valid (PWL-7, SES-2, STO-19, STO-20).
-- The batches of replace_handoff and exchange_handoff run it first, and also the batch of
-- complete_step_up (SES-5). The transaction holds the write lock from its start. Thus no
-- revocation comes between this read and the writes.
-- Parameters: ? the session, ? the user, ? the time now, ? the time now.
SELECT s.id
FROM pqauth_sessions AS s
JOIN pqauth_principals AS pr ON pr.id = s.user_id
WHERE s.id = ?
    AND s.user_id = ?
    AND pr.deleted_at IS NULL
    AND s.idle_expires_at > ?
    AND s.absolute_expires_at > ?
