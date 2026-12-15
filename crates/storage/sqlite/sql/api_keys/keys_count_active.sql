-- Counts the API keys of one owner that are not expired (AKY-1, STO-19).
-- Parameters: ? the owner, ? the time now.
SELECT count(*) AS "keys!: i64"
FROM pqauth_api_keys AS k
JOIN pqauth_principals AS pr ON pr.id = k.owner_id
WHERE k.owner_id = ? AND (k.expires_at IS NULL OR k.expires_at > ?)
    AND pr.deleted_at IS NULL
