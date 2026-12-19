-- Finds the consent of a user for a client and a resource (OAP-7). The batch is one transaction.
-- Thus the user cannot delete the consent before the batch completes.
-- Parameters: ? the user, ? the client, ? the resource or null for the issuer.
SELECT id
FROM pqauth_oauth_consents
WHERE user_id = ? AND client_id = ? AND resource_id IS ?
