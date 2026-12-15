-- Marks each second-factor challenge of a user as denied (TFA-4, SES-11). The batch of
-- remove_factors runs it after the deletion of the factor. Thus no sign-in with the old
-- factor completes after the removal.
-- The rules are the rules of challenge_deny.sql, with one difference: a claimed challenge
-- also gets the mark after its expiry. Its sign-in can still be in progress.
-- Parameters: ? the time now, ? the user, ? the time now.
UPDATE pqauth_challenges
SET denied_after_sign_in = COALESCE(denied_after_sign_in, consumed_at IS NOT NULL),
    consumed_at = COALESCE(consumed_at, ?)
WHERE user_id = ?
    AND purpose = 'sign_in_pending'
    AND (expires_at > ? OR consumed_at IS NOT NULL)
