-- Ends now each challenge of a pending sign-up for an address (CRD-4). The statement
-- changes only a challenge that does not expire before now.
-- Parameters: $1 the lowercase form of the address, $2 the time now.
UPDATE pqauth_challenges
SET expires_at = $2
WHERE expires_at > $2
    AND id IN (
        SELECT challenge_id FROM pqauth_pending_sign_ups WHERE email_normalized = $1
    )
