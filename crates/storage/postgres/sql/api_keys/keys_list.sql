-- Lists the API keys of one owner with their scopes, from the oldest to the newest (AKY-1,
-- STO-15). Each row has one scope. The rows of one key are together. The list of a deleted
-- owner is empty (STO-19).
-- Parameters: $1 the owner.
SELECT
    k.id, k.owner_id, pr.kind, k.created_by, k.name, k.display_prefix, k.rate_limit,
    k.expires_at, k.last_used_at, k.created_at, s.scope AS "scope?"
FROM pqauth_api_keys AS k
JOIN pqauth_principals AS pr ON pr.id = k.owner_id
LEFT JOIN pqauth_api_key_scopes AS s ON s.api_key_id = k.id
WHERE k.owner_id = $1 AND pr.deleted_at IS NULL
ORDER BY k.created_at, k.id, s.scope COLLATE "C"
