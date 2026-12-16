-- Writes a client (OAP-11). The batch writes its lists after it, in the same transaction.
-- Parameters: $1 the client, $2 the name, $3 the authentication method, $4 the digest of the
-- secret or null, $5 the authorization code grant, $6 the refresh grant, $7 the client
-- credentials grant, $8 the consent policy, $9 the subject type, $10 the token format or null,
-- $11 the token lifetime or null, $12 the time of creation, $13 the time of the last change.
INSERT INTO pqauth_oauth_clients (
    id, name, auth_method, secret_digest, grant_authorization_code, grant_refresh_token,
    grant_client_credentials, consent_policy, subject_type, token_format, token_lifetime,
    created_at, updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
