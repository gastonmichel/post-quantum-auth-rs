-- Deletes each grant of a user and a client for one resource (OAP-7, OAP-12). The batch of
-- delete_consent runs it. The cascade deletes the tokens.
-- Parameters: ? the user, ? the client, ? the resource or null for the issuer.
DELETE FROM pqauth_oauth_grants WHERE user_id = ? AND client_id = ? AND resource_id IS ?
