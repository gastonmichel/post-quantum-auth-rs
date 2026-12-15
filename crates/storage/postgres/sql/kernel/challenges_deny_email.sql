-- Marks each email sign-in, each step-up link and each pending provider sign-in of a user as
-- denied, with one statement (PWL-1, SES-5, SES-11, SES-12). Each other challenge of the user
-- stays, for example a second-factor challenge (TFA-7).
-- The rules are the rules of challenge_deny.sql, with one difference: a claimed challenge
-- also gets the mark after its expiry. Its sign-in can still be in progress.
-- Parameters: $1 the user, $2 the time now.
UPDATE pqauth_challenges
SET denied_after_sign_in = COALESCE(denied_after_sign_in, consumed_at IS NOT NULL),
    consumed_at = COALESCE(consumed_at, $2)
WHERE user_id = $1
    AND (
        purpose IN ('email_sign_in', 'step_up')
        OR (
            purpose = 'sign_in_pending'
            AND id IN (
                SELECT challenge_id FROM pqauth_pending_sign_ins
                WHERE factors = 'provider_sign_in'
            )
        )
    )
    AND (expires_at > $2 OR consumed_at IS NOT NULL)
