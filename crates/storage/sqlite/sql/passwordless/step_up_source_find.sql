-- Finds the session of a new step-up link, only if it is valid and if its user still has the
-- verified address (SES-5, SES-2, STO-19, STO-20). The batch of replace_step_up runs it first.
-- The transaction holds the write lock from its start. Thus no change of the address comes
-- between this read and the writes.
-- Parameters: ? the session, ? the user, ? the lowercase address, ? the time now,
-- ? the time now.
SELECT s.id
FROM pqauth_sessions AS s
JOIN pqauth_users AS u ON u.id = s.user_id
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE s.id = ?
    AND s.user_id = ?
    AND pr.deleted_at IS NULL
    AND u.email_normalized = ?
    AND u.email_verified_at IS NOT NULL
    AND s.idle_expires_at > ?
    AND s.absolute_expires_at > ?
