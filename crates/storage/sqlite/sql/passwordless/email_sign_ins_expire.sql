-- Ends now each challenge of an email sign-in for an address (PWL-1). The statement
-- changes only a challenge that does not expire before now.
-- Parameters: ? the time now, ? the time now, ? the lowercase form of the address.
UPDATE pqauth_challenges
SET expires_at = ?
WHERE expires_at > ?
    AND id IN (
        SELECT challenge_id FROM pqauth_pending_email_sign_ins WHERE email_normalized = ?
    )
