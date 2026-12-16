-- Deletes the scopes of a resource (OAP-11). The batch then writes the new list.
-- Parameters: $1 the resource.
DELETE FROM pqauth_oauth_resource_scopes WHERE resource_id = $1
