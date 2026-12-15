-- Deletes each recovery code of a user (TFA-4, TFA-8).
-- Parameters: ? the user.
DELETE FROM pqauth_recovery_codes WHERE user_id = ?
