-- Finds an API key of one owner, with its scopes (AKY-1, STO-15). Each row has the same key
-- and one scope. A key of a deleted owner does not come back (STO-19).
-- Parameters: $1 the owner, $2 the key.
SELECT
    k.id, k.owner_id, pr.kind, k.created_by, k.name, k.display_prefix, k.rate_limit,
    k.expires_at, k.last_used_at, k.created_at, s.scope AS "scope?"
FROM pqauth_api_keys AS k
JOIN pqauth_principals AS pr ON pr.id = k.owner_id
LEFT JOIN pqauth_api_key_scopes AS s ON s.api_key_id = k.id
WHERE k.owner_id = $1 AND k.id = $2 AND pr.deleted_at IS NULL
ORDER BY s.scope COLLATE "C"
