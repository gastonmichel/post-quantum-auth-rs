-- Gives a row if a resource has no scope (OAP-11). The batch of a change deleted each scope that
-- the feature read. If a scope stays, the resource changed after the read.
-- Parameters: ? the resource.
SELECT 1 AS "found!: i64"
WHERE NOT EXISTS (SELECT 1 FROM pqauth_oauth_resource_scopes WHERE resource_id = ?)
