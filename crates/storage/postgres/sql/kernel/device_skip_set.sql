-- Writes the "skip second factor until" time of a known device, for a completed sign-in (TFA-5).
-- The update writes the time only if the challenge is a consumed second-factor challenge of
-- the same user, with no deny mark (SES-11) and with no change of a factor after it started.
-- The statement first locks the challenge row with FOR SHARE. A password reset and a change
-- of a factor update the challenge row before they change the devices. Thus one waits for the
-- other, and no skip stays after the reset or the change.
-- Parameters: $1 the user, $2 the identifier of the device, $3 the challenge, $4 the time.
WITH sign_in AS (
    SELECT id FROM pqauth_challenges
    WHERE id = $3 AND user_id = $1 AND purpose = 'sign_in_pending'
        AND consumed_at IS NOT NULL AND denied_after_sign_in IS NULL AND NOT skip_refused
    FOR SHARE
)
UPDATE pqauth_devices SET skip_second_factor_until = $4
WHERE user_id = $1 AND id = $2 AND EXISTS (SELECT 1 FROM sign_in)
