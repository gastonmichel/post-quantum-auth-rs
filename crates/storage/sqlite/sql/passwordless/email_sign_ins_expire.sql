-- Ends each challenge of an email sign-in for an address (PWL-1). The new expiry is the
-- time of creation of the challenge. Thus no claim time after its creation can claim it.
-- The statement changes only a challenge that does not expire before now.
-- Parameters: ? the time now, ? the lowercase form of the address.
UPDATE pqauth_challenges
SET expires_at = created_at
WHERE expires_at > ?
    AND id IN (
        SELECT challenge_id FROM pqauth_pending_email_sign_ins WHERE email_normalized = ?
    )
