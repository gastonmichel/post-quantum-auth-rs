-- Counts the scope rows of the API keys that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: $1 the identifier of the user.
SELECT count(*) AS "scopes!"
FROM pqauth_api_key_scopes AS s
JOIN pqauth_api_keys AS k ON k.id = s.api_key_id
WHERE k.owner_id = $1
