-- Writes the resources of a client, one row for each resource of the array (OAP-11). The batch
-- locks the resources first.
-- Parameters: $1 the client, $2 the resources.
INSERT INTO pqauth_oauth_client_resources (client_id, resource_id)
SELECT $1, resource_id FROM unnest($2::uuid[]) AS given (resource_id)
