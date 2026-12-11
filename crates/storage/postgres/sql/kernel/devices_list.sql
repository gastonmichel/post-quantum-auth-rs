-- Lists the known devices of a user that do not expire before now (SES-11).
-- Parameters: $1 the user, $2 the time now.
SELECT
    id, user_id, token_digest, label, host(ip) AS "ip?", created_at,
    last_used_at, expires_at, skip_second_factor_until
FROM pqauth_devices
WHERE user_id = $1 AND expires_at > $2
ORDER BY id
