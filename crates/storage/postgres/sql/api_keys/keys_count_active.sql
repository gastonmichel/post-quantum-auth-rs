-- Counts the API keys of one owner that are not expired (AKY-1, STO-19).
-- Parameters: $1 the owner, $2 the time now.
SELECT count(*) AS "keys!"
FROM pqauth_api_keys AS k
JOIN pqauth_principals AS pr ON pr.id = k.owner_id
WHERE k.owner_id = $1 AND (k.expires_at IS NULL OR k.expires_at > $2)
    AND pr.deleted_at IS NULL
