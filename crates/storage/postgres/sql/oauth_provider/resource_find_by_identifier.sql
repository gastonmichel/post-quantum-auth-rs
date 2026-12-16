-- Finds the resource with an identifier, with its scopes (OAP-11, RFC 8707, STO-15). Each row
-- has one scope. The comparison is exact.
-- Parameters: $1 the identifier.
SELECT
    r.id, r.identifier, r.name, r.token_format, r.token_lifetime, r.created_at, r.updated_at,
    s.scope AS "scope?"
FROM pqauth_oauth_resources AS r
LEFT JOIN pqauth_oauth_resource_scopes AS s ON s.resource_id = r.id
WHERE r.identifier = $1
ORDER BY s.scope COLLATE "C"
