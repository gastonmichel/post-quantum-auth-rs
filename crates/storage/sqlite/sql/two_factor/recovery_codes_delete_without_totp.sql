-- Deletes each recovery code of a user with no active TOTP factor (PKY-12, TFA-4). The batches
-- of the choice of a passkey run it. The codes stay while the user has the active factor.
-- Parameters: ? the user, ? the user.
DELETE FROM pqauth_recovery_codes
WHERE user_id = ?
    AND NOT EXISTS (
        SELECT 1 FROM pqauth_totp AS t WHERE t.user_id = ? AND t.status = 'active'
    )
