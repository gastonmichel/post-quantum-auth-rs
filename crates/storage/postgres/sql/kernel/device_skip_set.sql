-- Writes the "skip second factor until" time of a known device, for a completed sign-in (TFA-5).
-- The update writes the time only if the challenge is a consumed second-factor challenge of
-- the same user, with no deny mark (SES-11) and with no change of a factor after it started.
-- The pending sign-in row must exist. If it has a known device, that is the device of the call.
-- The statement first locks the challenge row with FOR SHARE. A password reset and a change
-- of a factor update the challenge row before they change the devices. Thus one waits for the
-- other, and no skip stays after the reset or the change.
-- Parameters: $1 the user, $2 the identifier of the device, $3 the challenge, $4 the time.
WITH sign_in AS (
    SELECT c.id
    FROM pqauth_challenges AS c
    JOIN pqauth_pending_sign_ins AS p ON p.challenge_id = c.id
    WHERE c.id = $3 AND c.user_id = $1 AND c.purpose = 'sign_in_pending'
        AND c.consumed_at IS NOT NULL AND c.denied_after_sign_in IS NULL AND NOT c.skip_refused
        AND (p.known_device_id IS NULL OR p.known_device_id = $2)
    FOR SHARE OF c
)
UPDATE pqauth_devices SET skip_second_factor_until = $4
WHERE user_id = $1 AND id = $2 AND EXISTS (SELECT 1 FROM sign_in)
