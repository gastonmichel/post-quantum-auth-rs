-- Marks each email sign-in and each step-up link of a user as denied, with one statement
-- (PWL-1, SES-5, SES-11). Each other challenge of the user stays (TFA-7).
-- The rules are the rules of challenge_deny.sql, with one difference: a claimed challenge
-- also gets the mark after its expiry. Its sign-in can still be in progress.
-- Parameters: ? the time now, ? the user, ? the time now.
UPDATE pqauth_challenges
SET denied_after_sign_in = COALESCE(denied_after_sign_in, consumed_at IS NOT NULL),
    consumed_at = COALESCE(consumed_at, ?)
WHERE user_id = ?
    AND purpose IN ('email_sign_in', 'step_up')
    AND (expires_at > ? OR consumed_at IS NOT NULL)
