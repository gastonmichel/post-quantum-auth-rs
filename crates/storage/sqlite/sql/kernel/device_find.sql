-- Finds the known device of a user with a token digest, if it does not expire before now (SES-11).
-- Parameters: ? the user, ? the token digest, ? the time now.
SELECT
    id, user_id, token_digest, label, ip, created_at,
    last_used_at, expires_at, skip_second_factor_until
FROM pqauth_devices
WHERE user_id = ? AND token_digest = ? AND expires_at > ?
