-- Writes an opaque access token (OAP-12, CRY-5).
-- Parameters: $1 the digest, $2 the client, $3 the grant or null, $4 the resource or null for the
-- issuer, $5 the time now, $6 the expiry.
INSERT INTO pqauth_oauth_access_tokens (
    digest, client_id, grant_id, resource_id, created_at, expires_at
)
VALUES ($1, $2, $3, $4, $5, $6)
