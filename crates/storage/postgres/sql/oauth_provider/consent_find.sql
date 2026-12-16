-- Finds the consent of a user for a client and a resource, one row for each scope (OAP-7,
-- STO-15).
-- Parameters: $1 the user, $2 the client, $3 the resource or null for the issuer.
SELECT
    c.id, c.user_id, c.client_id, c.resource_id, c.created_at, c.updated_at,
    s.scope AS "scope?"
FROM pqauth_oauth_consents AS c
LEFT JOIN pqauth_oauth_consent_scopes AS s ON s.consent_id = c.id
WHERE c.user_id = $1 AND c.client_id = $2 AND c.resource_id IS NOT DISTINCT FROM $3
ORDER BY s.scope COLLATE "C"
