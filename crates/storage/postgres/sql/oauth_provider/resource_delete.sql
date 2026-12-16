-- Deletes a resource (OAP-11). The cascade deletes its scopes and its link to each client
-- (STO-14).
-- Parameters: $1 the resource.
DELETE FROM pqauth_oauth_resources WHERE id = $1
