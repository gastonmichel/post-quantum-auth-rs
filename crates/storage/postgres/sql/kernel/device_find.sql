-- Finds the known device of a user with a token digest, if it does not expire before now (SES-11).
-- Parameters: $1 the user, $2 the token digest, $3 the time now.
SELECT
    id, user_id, token_digest, label, host(ip) AS "ip?", created_at,
    last_used_at, expires_at, skip_second_factor_until
FROM pqauth_devices
WHERE user_id = $1 AND token_digest = $2 AND expires_at > $3
