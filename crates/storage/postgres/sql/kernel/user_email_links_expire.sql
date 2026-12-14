-- Ends now each open link of an email change, each open password reset link and each open
-- verification link of a user (CRD-4, CRD-5, CRD-6). The call of set_email runs it. Thus a
-- link of an earlier request cannot apply a different address later, and a link from the
-- old mailbox stops.
-- Parameters: $1 the time now, $2 the user.
UPDATE pqauth_challenges
SET expires_at = $1
WHERE user_id = $2
    AND purpose IN (
        'email_change_verify', 'email_change_approve', 'password_reset', 'email_verification'
    )
    AND expires_at > $1
