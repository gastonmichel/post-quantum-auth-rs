-- Deletes each grant of a user and a client for one resource (OAP-7, OAP-12). The batch of
-- delete_consent runs it. The cascade deletes the tokens.
-- Parameters: $1 the user, $2 the client, $3 the resource or null for the issuer.
DELETE FROM pqauth_oauth_grants
WHERE user_id = $1 AND client_id = $2 AND resource_id IS NOT DISTINCT FROM $3
