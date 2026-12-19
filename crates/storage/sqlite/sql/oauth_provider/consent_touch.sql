-- Sets the time of the last change of the consent of a user for a client and a resource, only if
-- the consent does not have the scope (OAP-7). The batch then adds the scope.
-- Parameters: ? the time now, ? the user, ? the client, ? the resource or null for the issuer,
-- ? the scope.
-- Returns a row only if the consent does not have the scope.
UPDATE pqauth_oauth_consents
SET updated_at = ?
WHERE user_id = ? AND client_id = ? AND resource_id IS ?
    AND NOT EXISTS (
        SELECT 1 FROM pqauth_oauth_consent_scopes AS s
        WHERE s.consent_id = pqauth_oauth_consents.id AND s.scope = ?
    )
RETURNING id
