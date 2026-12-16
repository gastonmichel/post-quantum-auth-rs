-- Deletes the URIs of a client, of each kind (OAP-11). The batch then writes the new list.
-- Parameters: $1 the client.
DELETE FROM pqauth_oauth_client_uris WHERE client_id = $1
