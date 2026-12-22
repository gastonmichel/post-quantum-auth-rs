-- Gives a row if the user has fewer passkeys than the maximum (PKY-4). The batch of
-- create_passkey locks the user first. Thus the count stays correct until the commit.
-- Parameters: $1 the user, $2 the maximum count of passkeys.
SELECT 1 AS "below!"
WHERE (SELECT count(*) FROM pqauth_passkeys WHERE user_id = $1) < $2::bigint
