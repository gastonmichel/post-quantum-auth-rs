-- Lists the known devices of a user that do not expire before now (SES-11).
-- Parameters: ? the user, ? the time now.
SELECT
    id, user_id, token_digest, label, ip, created_at,
    last_used_at, expires_at, skip_second_factor_until
FROM pqauth_devices
WHERE user_id = ? AND expires_at > ?
ORDER BY id
