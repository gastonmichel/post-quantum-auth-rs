-- Deletes each recovery code of a user with no choice of a passkey as a second factor (PKY-12,
-- TFA-8). The batches that delete the TOTP factor run it. The codes stay while the user has the
-- choice.
-- Parameters: ? the user, ? the user.
DELETE FROM pqauth_recovery_codes
WHERE user_id = ?
    AND NOT EXISTS (SELECT 1 FROM pqauth_passkey_factors AS f WHERE f.user_id = ?)
