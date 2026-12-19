-- Gives a row if no list of a client has an entry (OAP-11). The batch of a change deleted each
-- entry that the feature read. If an entry stays, the client changed after the read.
-- Parameters: ? the client, ? the client, ? the client.
SELECT 1 AS "found!: i64"
WHERE NOT EXISTS (SELECT 1 FROM pqauth_oauth_client_uris WHERE client_id = ?)
    AND NOT EXISTS (SELECT 1 FROM pqauth_oauth_client_scopes WHERE client_id = ?)
    AND NOT EXISTS (SELECT 1 FROM pqauth_oauth_client_resources WHERE client_id = ?)
