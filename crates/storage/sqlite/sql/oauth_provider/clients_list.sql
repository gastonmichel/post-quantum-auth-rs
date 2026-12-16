-- Lists the clients with their lists, in the sequence of the identifiers (OAP-11, API-8). Each
-- row has one entry of one list, and kind names the list. The rows of one client are together.
-- The limit applies to the clients, not to the rows.
-- Parameters: ? the last identifier of the page before or an empty text, ? the maximum count of
-- clients.
WITH page AS (SELECT * FROM pqauth_oauth_clients WHERE id > ? ORDER BY id LIMIT ?)
SELECT
    c.id AS "id!", c.name AS "name!", c.auth_method AS "auth_method!",
    c.grant_authorization_code AS "grant_authorization_code!",
    c.grant_refresh_token AS "grant_refresh_token!",
    c.grant_client_credentials AS "grant_client_credentials!",
    c.consent_policy AS "consent_policy!", c.subject_type AS "subject_type!",
    c.token_format AS "token_format?", c.token_lifetime AS "token_lifetime?",
    c.created_at AS "created_at!", c.updated_at AS "updated_at!",
    l.kind AS "kind?: String", l.value AS "value?: String"
FROM page AS c
LEFT JOIN (
    SELECT client_id, kind, uri AS value FROM pqauth_oauth_client_uris
    WHERE client_id IN (SELECT id FROM page)
    UNION ALL
    SELECT client_id, 'scope', scope FROM pqauth_oauth_client_scopes
    WHERE client_id IN (SELECT id FROM page)
    UNION ALL
    SELECT client_id, 'resource', resource_id FROM pqauth_oauth_client_resources
    WHERE client_id IN (SELECT id FROM page)
) AS l ON l.client_id = c.id
ORDER BY c.id, l.kind, l.value
