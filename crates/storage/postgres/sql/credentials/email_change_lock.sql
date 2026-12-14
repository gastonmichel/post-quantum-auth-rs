-- Locks the pending email change of a user, and reads it with the current address (CRD-6,
-- STO-3). The batch of answer_email_change runs it first. Thus the answers to the two links
-- run one after the other. A change of a deleted user gives no row (STO-19).
-- Parameters: $1 the user.
SELECT
    p.email, p.email_normalized, p.verify_challenge_id, p.approve_challenge_id,
    p.session_id, u.email AS old_email
FROM pqauth_pending_email_changes AS p
JOIN pqauth_users AS u ON u.id = p.user_id
JOIN pqauth_principals AS pr ON pr.id = p.user_id
WHERE p.user_id = $1 AND pr.deleted_at IS NULL
FOR UPDATE OF p
