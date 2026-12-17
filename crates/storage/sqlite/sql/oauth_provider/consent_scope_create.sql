-- Adds one scope to the consent of a user for a client and a resource (OAP-7, STO-11). A scope
-- that the consent has stays.
-- Parameters: ? the scope, ? the user, ? the client, ? the resource or null for the issuer.
INSERT INTO pqauth_oauth_consent_scopes (consent_id, scope)
SELECT id, ? FROM pqauth_oauth_consents
WHERE user_id = ? AND client_id = ? AND resource_id IS ?
ON CONFLICT (consent_id, scope) DO NOTHING
