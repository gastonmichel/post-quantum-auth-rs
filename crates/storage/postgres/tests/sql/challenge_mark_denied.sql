-- Writes the deny mark on a consumed challenge, as the batch of a password reset does.
-- Parameters: $1 the identifier of the challenge.
UPDATE pqauth_challenges SET denied_after_sign_in = true WHERE id = $1
