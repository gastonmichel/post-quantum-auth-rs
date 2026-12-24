-- Finds the active TOTP factor of a user, in a batch of the choice of a passkey that locked
-- the user (PKY-12, TFA-4). The recovery codes stay while the user has the active factor.
-- Parameters: $1 the user.
SELECT 1 AS "active!" FROM pqauth_totp WHERE user_id = $1 AND status = 'active'
