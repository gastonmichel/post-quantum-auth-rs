-- Changes the values of a resource (OAP-11). It changes no row if a value is not the value that
-- the feature read (ARC-6). The batch compares the scopes before it. The identifier and the time
-- of creation do not change.
-- Parameters: ? the name, ? the token format, ? the token lifetime or null, ? the time now,
-- ? the resource. Then the values that the feature read: ? the identifier, ? the name, ? the
-- token format, ? the token lifetime or null, ? the time of creation, ? the time of the last
-- change.
UPDATE pqauth_oauth_resources
SET name = ?, token_format = ?, token_lifetime = ?, updated_at = ?
WHERE id = ?
    AND identifier = ?
    AND name = ?
    AND token_format = ?
    AND token_lifetime IS ?
    AND created_at = ?
    AND updated_at = ?
