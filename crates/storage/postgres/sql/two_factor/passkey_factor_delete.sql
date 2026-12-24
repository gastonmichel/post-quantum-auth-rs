-- Deletes the choice of a user to use a passkey as a second factor (PKY-12, TFA-4). The
-- passkeys stay.
-- Parameters: $1 the user.
DELETE FROM pqauth_passkey_factors WHERE user_id = $1
