-- Lists the consents of a user with their names, in the sequence of the identifiers (OAP-7,
-- API-8). Each row has one scope. The rows of one consent are together. The limit applies to the
-- consents, not to the rows.
-- Parameters: $1 the user, $2 the last identifier of the page before or null, $3 the maximum
-- count of consents.
SELECT
    c.id, c.user_id, c.client_id, c.resource_id, c.created_at, c.updated_at,
    s.scope AS "scope?", o.name AS client_name,
    r.identifier AS "resource_identifier?", r.name AS "resource_name?"
FROM (
    SELECT * FROM pqauth_oauth_consents
    WHERE user_id = $1 AND ($2::uuid IS NULL OR id > $2)
    ORDER BY id
    LIMIT $3
) AS c
JOIN pqauth_oauth_clients AS o ON o.id = c.client_id
LEFT JOIN pqauth_oauth_resources AS r ON r.id = c.resource_id
LEFT JOIN pqauth_oauth_consent_scopes AS s ON s.consent_id = c.id
ORDER BY c.id, s.scope COLLATE "C"
