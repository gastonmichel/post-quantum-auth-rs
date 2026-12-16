-- Writes the URIs of a client of one kind, one row for each URI of the array (OAP-11, STO-11).
-- Parameters: $1 the client, $2 the kind, $3 the URIs.
INSERT INTO pqauth_oauth_client_uris (client_id, kind, uri)
SELECT $1, $2, uri FROM unnest($3::text[]) AS given (uri)
