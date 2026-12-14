-- Ends now each open link of an email change and each open password reset link of a user
-- (CRD-5, CRD-6). The call of set_email runs it. Thus a link of an earlier request cannot
-- apply a different address later, and a reset link from the old mailbox stops.
-- Parameters: ? the time now, ? the user, ? the time now again.
UPDATE pqauth_challenges
SET expires_at = ?
WHERE user_id = ?
    AND purpose IN ('email_change_verify', 'email_change_approve', 'password_reset')
    AND expires_at > ?
