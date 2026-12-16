-- Writes a client (OAP-11). The batch writes its lists after it, in the same transaction.
-- Parameters: ? the client, ? the name, ? the authentication method, ? the digest of the secret
-- or null, ? the authorization code grant, ? the refresh grant, ? the client credentials grant,
-- ? the consent policy, ? the subject type, ? the token format or null, ? the token lifetime or
-- null, ? the time of creation, ? the time of the last change.
INSERT INTO pqauth_oauth_clients (
    id, name, auth_method, secret_digest, grant_authorization_code, grant_refresh_token,
    grant_client_credentials, consent_policy, subject_type, token_format, token_lifetime,
    created_at, updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
