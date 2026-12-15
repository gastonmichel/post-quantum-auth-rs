-- Writes the "skip second factor until" time of a known device, for a completed sign-in (TFA-5).
-- The update writes the time only if the challenge is a consumed second-factor challenge of
-- the same user, with no deny mark (SES-11) and with no change of a factor after it started.
-- The pending sign-in row must exist. If it has a known device, that is the device of the call.
-- One statement holds the write lock of the database. Thus a password reset or a change of a
-- factor cannot run between the read of the challenge and the update.
-- Parameters: ? the time, ? the user, ? the identifier of the device, ? the challenge.
UPDATE pqauth_devices SET skip_second_factor_until = ?
WHERE user_id = ? AND id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_challenges AS c
        JOIN pqauth_pending_sign_ins AS p ON p.challenge_id = c.id
        WHERE c.id = ? AND c.user_id = pqauth_devices.user_id AND c.purpose = 'sign_in_pending'
            AND c.consumed_at IS NOT NULL AND c.denied_after_sign_in IS NULL
            AND c.skip_refused = 0
            AND (p.known_device_id IS NULL OR p.known_device_id = pqauth_devices.id)
    )
