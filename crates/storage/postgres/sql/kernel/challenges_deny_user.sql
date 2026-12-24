-- Marks each sign-in challenge of a user as denied, with one statement (SES-11). An
-- email sign-in is a sign-in challenge too (PWL-1). A handoff code also stops (PWL-7), and
-- a step-up link (SES-5), an open passkey registration (PKY-9), and an open passkey challenge
-- of a second factor or of a step-up (PKY-12).
-- The rules are the rules of challenge_deny.sql, with one difference: a claimed challenge
-- also gets the mark after its expiry. Its sign-in can still be in progress.
-- Parameters: $1 the user, $2 the time now.
UPDATE pqauth_challenges
SET denied_after_sign_in = COALESCE(denied_after_sign_in, consumed_at IS NOT NULL),
    consumed_at = COALESCE(consumed_at, $2)
WHERE user_id = $1
    AND purpose IN (
        'sign_in_pending', 'device_confirmation', 'email_sign_in', 'handoff', 'step_up',
        'passkey_registration', 'passkey_second_factor', 'passkey_step_up'
    )
    AND (expires_at > $2 OR consumed_at IS NOT NULL)
