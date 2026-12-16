-- Finds a client with its lists (OAP-11, STO-15). Each row has one entry of one list, and kind
-- names the list. A client with no entry has one row. The digest of the secret is not in the
-- result.
-- Parameters: $1 the client.
SELECT
    c.id, c.name, c.auth_method, c.grant_authorization_code, c.grant_refresh_token,
    c.grant_client_credentials, c.consent_policy, c.subject_type, c.token_format,
    c.token_lifetime, c.created_at, c.updated_at,
    l.kind AS "kind?", l.value AS "value?"
FROM pqauth_oauth_clients AS c
LEFT JOIN LATERAL (
    SELECT u.kind, u.uri AS value FROM pqauth_oauth_client_uris AS u WHERE u.client_id = c.id
    UNION ALL
    SELECT 'scope', s.scope FROM pqauth_oauth_client_scopes AS s WHERE s.client_id = c.id
    UNION ALL
    SELECT 'resource', r.resource_id::text
    FROM pqauth_oauth_client_resources AS r WHERE r.client_id = c.id
) AS l ON true
WHERE c.id = $1
ORDER BY l.kind, l.value COLLATE "C"
