-- Marks each second-factor challenge of a user, so that its sign-in can set no skip (TFA-5).
-- The batch of each change of a factor runs it before device_skips_clear.sql. The batch holds
-- the write lock. Thus a sign-in with the old factor cannot set a skip after the change (STO-3).
-- The statement changes rows only while the user has a factor that is not pending or the choice of a passkey
-- (PKY-12). Thus a batch
-- that makes a factor active runs it after that change, and a batch that deletes a factor runs it
-- before. A status that pqauth cannot read was possibly active (STO-3).
-- Parameters: ? the user.
UPDATE pqauth_challenges SET skip_refused = 1
WHERE user_id = ? AND purpose = 'sign_in_pending' AND skip_refused = 0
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
