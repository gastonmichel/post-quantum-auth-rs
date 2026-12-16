-- Writes a resource if no resource has the identifier (OAP-11). The batch writes its scopes
-- after it, in the same transaction.
-- Parameters: ? the resource, ? the identifier, ? the name, ? the token format, ? the token
-- lifetime or null, ? the time of creation, ? the time of the last change.
INSERT INTO pqauth_oauth_resources (
    id, identifier, name, token_format, token_lifetime, created_at, updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (identifier) DO NOTHING
