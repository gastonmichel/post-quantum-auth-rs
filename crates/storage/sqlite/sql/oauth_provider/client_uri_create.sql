-- Writes one URI of a client (OAP-11, STO-11).
-- Parameters: ? the client, ? the kind, ? the URI.
INSERT INTO pqauth_oauth_client_uris (client_id, kind, uri) VALUES (?, ?, ?)
