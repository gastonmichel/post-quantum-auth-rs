-- Finds a resource with its scopes (OAP-11, STO-15). Each row has one scope.
-- Parameters: $1 the resource.
SELECT
    r.id, r.identifier, r.name, r.token_format, r.token_lifetime, r.created_at, r.updated_at,
    s.scope AS "scope?"
FROM pqauth_oauth_resources AS r
LEFT JOIN pqauth_oauth_resource_scopes AS s ON s.resource_id = r.id
WHERE r.id = $1
ORDER BY s.scope COLLATE "C"
