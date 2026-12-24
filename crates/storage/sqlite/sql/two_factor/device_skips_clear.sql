-- Clears the "skip second factor until" time of each known device of a user, in the batch of
-- a change of a factor (TFA-5, STO-3). The devices stay known. The statement changes rows only
-- while the user has a factor that is not pending or the choice of a passkey
-- (PKY-12). A status that pqauth cannot read was possibly
-- active (STO-3).
-- Parameters: ? the user.
UPDATE pqauth_devices SET skip_second_factor_until = NULL
WHERE user_id = ? AND skip_second_factor_until IS NOT NULL
    AND (
        EXISTS (
            SELECT 1 FROM pqauth_totp AS t
            WHERE t.user_id = pqauth_devices.user_id AND t.status <> 'pending'
        )
        OR EXISTS (
            SELECT 1 FROM pqauth_passkey_factors AS f
            WHERE f.user_id = pqauth_devices.user_id
        )
    )
