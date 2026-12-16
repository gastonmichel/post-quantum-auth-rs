-- Changes the values of a resource (OAP-11). The batch compares the resource first. The
-- identifier and the time of creation do not change.
-- Parameters: ? the name, ? the token format, ? the token lifetime or null, ? the time now,
-- ? the resource.
UPDATE pqauth_oauth_resources
SET name = ?, token_format = ?, token_lifetime = ?, updated_at = ?
WHERE id = ?
