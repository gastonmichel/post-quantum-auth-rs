-- Deletes the links of a client to its resources (OAP-11). The batch then writes the new list.
-- Parameters: $1 the client.
DELETE FROM pqauth_oauth_client_resources WHERE client_id = $1
