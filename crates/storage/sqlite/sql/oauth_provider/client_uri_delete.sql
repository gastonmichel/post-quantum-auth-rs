-- Deletes one URI of a client (OAP-11). A change of a client deletes each URI that the feature
-- read. If one of them is not there, the client changed after the read.
-- Parameters: ? the client, ? the kind, ? the URI.
DELETE FROM pqauth_oauth_client_uris WHERE client_id = ? AND kind = ? AND uri = ?
