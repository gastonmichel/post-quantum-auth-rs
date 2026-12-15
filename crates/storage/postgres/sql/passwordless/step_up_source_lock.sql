-- Locks the session of a new step-up link, only if it is valid and if its user still has the
-- verified address (SES-5, SES-2, STO-19, STO-20). The batch of replace_step_up runs it first.
-- The locks and their sequence are the locks of handoff_source_lock.sql. Thus a change of the
-- address and this batch run one after the other.
-- Parameters: $1 the session, $2 the user, $3 the time now, $4 the lowercase address.
SELECT s.id
FROM pqauth_principals AS pr
JOIN pqauth_users AS u ON u.id = pr.id
JOIN pqauth_sessions AS s ON s.user_id = u.id
WHERE pr.id = $2
    AND pr.deleted_at IS NULL
    AND u.email_normalized = $4
    AND u.email_verified_at IS NOT NULL
    AND s.id = $1
    AND s.idle_expires_at > $3
    AND s.absolute_expires_at > $3
FOR SHARE OF pr, u FOR NO KEY UPDATE OF s
