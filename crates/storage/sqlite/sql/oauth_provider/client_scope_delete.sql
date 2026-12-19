-- Deletes one scope of a client (OAP-11). A change of a client deletes each scope that the feature
-- read. If one of them is not there, the client changed after the read.
-- Parameters: ? the client, ? the scope.
DELETE FROM pqauth_oauth_client_scopes WHERE client_id = ? AND scope = ?
