-- Deletes one scope of a resource (OAP-11). A change of a resource deletes each scope that the
-- feature read. If one of them is not there, the resource changed after the read.
-- Parameters: ? the resource, ? the scope.
DELETE FROM pqauth_oauth_resource_scopes WHERE resource_id = ? AND scope = ?
