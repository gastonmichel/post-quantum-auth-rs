-- Lists the resources with their scopes, in the sequence of the identifiers of the rows (OAP-11,
-- API-8). Each row has one scope. The rows of one resource are together. The limit applies to
-- the resources, not to the rows.
-- Parameters: $1 the last identifier of the page before or null, $2 the maximum count of
-- resources.
SELECT
    r.id, r.identifier, r.name, r.token_format, r.token_lifetime, r.created_at, r.updated_at,
    s.scope AS "scope?"
FROM (
    SELECT * FROM pqauth_oauth_resources
    WHERE $1::uuid IS NULL OR id > $1
    ORDER BY id
    LIMIT $2
) AS r
LEFT JOIN pqauth_oauth_resource_scopes AS s ON s.resource_id = r.id
ORDER BY r.id, s.scope COLLATE "C"
