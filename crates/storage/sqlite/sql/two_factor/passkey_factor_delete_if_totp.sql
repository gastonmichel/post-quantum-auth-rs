-- Deletes the choice of a user to use a passkey as a second factor, only if the user has an
-- active TOTP factor (PKY-12, TFA-8). The batch runs it after its guards. The passkeys and the
-- recovery codes stay.
-- Parameters: ? the user, ? the user.
DELETE FROM pqauth_passkey_factors
WHERE user_id = ?
    AND EXISTS (SELECT 1 FROM pqauth_totp AS t WHERE t.user_id = ? AND t.status = 'active')
