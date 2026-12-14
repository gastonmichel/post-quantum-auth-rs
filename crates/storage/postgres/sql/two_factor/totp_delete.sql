-- Deletes the TOTP factor of a user, and gives its status (TFA-8).
-- Parameters: $1 the user.
DELETE FROM pqauth_totp WHERE user_id = $1 RETURNING status
