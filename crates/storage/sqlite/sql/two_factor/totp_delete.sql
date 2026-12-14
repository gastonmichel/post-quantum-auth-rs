-- Deletes the TOTP factor of a user, and gives its status (TFA-8).
-- Parameters: ? the user.
DELETE FROM pqauth_totp WHERE user_id = ? RETURNING status
