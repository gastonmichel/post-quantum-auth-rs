-- Writes a resource if no resource has the identifier (OAP-11). The batch writes its scopes
-- after it, in the same transaction.
-- Parameters: $1 the resource, $2 the identifier, $3 the name, $4 the token format, $5 the token
-- lifetime or null, $6 the time of creation, $7 the time of the last change.
INSERT INTO pqauth_oauth_resources (
    id, identifier, name, token_format, token_lifetime, created_at, updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (identifier) DO NOTHING
