-- Writes the link of a client to one resource (OAP-11). It writes no row for an unknown resource.
-- Parameters: ? the client, ? the resource.
INSERT INTO pqauth_oauth_client_resources (client_id, resource_id)
SELECT ?, id FROM pqauth_oauth_resources WHERE id = ?
