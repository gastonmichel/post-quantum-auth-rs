-- Deletes each recovery code of a user (TFA-4, TFA-8).
-- Parameters: $1 the user.
DELETE FROM pqauth_recovery_codes WHERE user_id = $1
