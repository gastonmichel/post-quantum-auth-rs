-- Finds the choice of a user to use a passkey as a second factor, in a batch that locked the
-- user (PKY-12, TFA-4). The recovery codes stay while the user has the choice.
-- Parameters: $1 the user.
SELECT 1 AS "on!" FROM pqauth_passkey_factors WHERE user_id = $1
