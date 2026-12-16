-- Writes an opaque access token (OAP-12, CRY-5).
-- Parameters: ? the digest, ? the client, ? the grant or null, ? the resource or null for the
-- issuer, ? the time now, ? the expiry.
INSERT INTO pqauth_oauth_access_tokens (
    digest, client_id, grant_id, resource_id, created_at, expires_at
)
VALUES (?, ?, ?, ?, ?, ?)
