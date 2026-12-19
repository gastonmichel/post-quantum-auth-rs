-- Deletes the link of a client to one resource (OAP-11). A change of a client deletes each link
-- that the feature read. If one of them is not there, the client changed after the read.
-- Parameters: ? the client, ? the resource.
DELETE FROM pqauth_oauth_client_resources WHERE client_id = ? AND resource_id = ?
