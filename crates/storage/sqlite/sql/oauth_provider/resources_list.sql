-- Lists the resources with their scopes, in the sequence of the identifiers of the rows (OAP-11,
-- API-8). Each row has one scope. The rows of one resource are together. The limit applies to
-- the resources, not to the rows.
-- Parameters: ? the last identifier of the page before or an empty text, ? the maximum count of
-- resources.
SELECT
    r.id, r.identifier, r.name, r.token_format, r.token_lifetime, r.created_at, r.updated_at,
    s.scope AS "scope?"
FROM pqauth_oauth_resources AS r
LEFT JOIN pqauth_oauth_resource_scopes AS s ON s.resource_id = r.id
WHERE r.id IN (
    SELECT id FROM pqauth_oauth_resources WHERE id > ? ORDER BY id LIMIT ?
)
ORDER BY r.id, s.scope
