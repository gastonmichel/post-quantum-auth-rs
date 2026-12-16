-- Changes the values of a resource (OAP-11). The batch locks the resource and compares it first.
-- The identifier and the time of creation do not change.
-- Parameters: $1 the resource, $2 the name, $3 the token format, $4 the token lifetime or null,
-- $5 the time now.
UPDATE pqauth_oauth_resources
SET name = $2, token_format = $3, token_lifetime = $4, updated_at = $5
WHERE id = $1
