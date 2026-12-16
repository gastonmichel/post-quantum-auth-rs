-- Deletes the scopes of a client (OAP-11). The batch then writes the new list.
-- Parameters: ? the client.
DELETE FROM pqauth_oauth_client_scopes WHERE client_id = ?
