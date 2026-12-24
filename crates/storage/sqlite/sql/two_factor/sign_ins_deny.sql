-- Marks each second-factor challenge of a user as denied (TFA-4, SES-11). The batch of
-- remove_factors runs it before the deletion of the factor, and it holds the write lock. Thus
-- no sign-in with the old factor completes after the removal. The statement changes rows only
-- while the user has a factor that is not pending or the choice of a passkey
-- (PKY-12). A status that pqauth cannot read was possibly
-- active (STO-3).
-- The rules are the rules of challenge_deny.sql, with one difference: a claimed challenge
-- also gets the mark after its expiry. Its sign-in can still be in progress.
-- Parameters: ? the time now, ? the user, ? the time now.
UPDATE pqauth_challenges
SET denied_after_sign_in = COALESCE(denied_after_sign_in <> 0, consumed_at IS NOT NULL),
    consumed_at = COALESCE(consumed_at, ?)
WHERE user_id = ?
    AND purpose = 'sign_in_pending'
    AND (expires_at > ? OR consumed_at IS NOT NULL)
    AND (
        EXISTS (
            SELECT 1 FROM pqauth_totp AS t
            WHERE t.user_id = pqauth_challenges.user_id AND t.status <> 'pending'
        )
        OR EXISTS (
            SELECT 1 FROM pqauth_passkey_factors AS f
            WHERE f.user_id = pqauth_challenges.user_id
        )
    )
