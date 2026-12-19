-- Finds one scope of the consent of a user for a client and a resource (OAP-7).
-- Parameters: ? the user, ? the client, ? the resource or null for the issuer, ? the scope.
SELECT s.scope
FROM pqauth_oauth_consents AS c
JOIN pqauth_oauth_consent_scopes AS s ON s.consent_id = c.id
WHERE c.user_id = ? AND c.client_id = ? AND c.resource_id IS ? AND s.scope = ?
