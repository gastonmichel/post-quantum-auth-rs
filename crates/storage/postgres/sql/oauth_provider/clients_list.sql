-- Lists the clients with their lists, in the sequence of the identifiers (OAP-11, API-8). Each
-- row has one entry of one list, and kind names the list. The rows of one client are together.
-- The limit applies to the clients, not to the rows.
-- Parameters: $1 the last identifier of the page before or null, $2 the maximum count of
-- clients.
SELECT
    c.id, c.name, c.auth_method, c.grant_authorization_code, c.grant_refresh_token,
    c.grant_client_credentials, c.consent_policy, c.subject_type, c.token_format,
    c.token_lifetime, c.created_at, c.updated_at,
    l.kind AS "kind?", l.value AS "value?"
FROM (
    SELECT * FROM pqauth_oauth_clients
    WHERE $1::uuid IS NULL OR id > $1
    ORDER BY id
    LIMIT $2
) AS c
LEFT JOIN LATERAL (
    SELECT u.kind, u.uri AS value FROM pqauth_oauth_client_uris AS u WHERE u.client_id = c.id
    UNION ALL
    SELECT 'scope', s.scope FROM pqauth_oauth_client_scopes AS s WHERE s.client_id = c.id
    UNION ALL
    SELECT 'resource', r.resource_id::text
    FROM pqauth_oauth_client_resources AS r WHERE r.client_id = c.id
) AS l ON true
ORDER BY c.id, l.kind, l.value COLLATE "C"
