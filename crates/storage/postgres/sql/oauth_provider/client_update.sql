-- Changes the values of a client (OAP-11). The batch locks the client and compares it first.
-- The secret, the subject type and the time of creation do not change.
-- Parameters: $1 the client, $2 the name, $3 the authentication method, $4 the authorization
-- code grant, $5 the refresh grant, $6 the client credentials grant, $7 the consent policy,
-- $8 the token format or null, $9 the token lifetime or null, $10 the time now.
UPDATE pqauth_oauth_clients
SET
    name = $2,
    auth_method = $3,
    grant_authorization_code = $4,
    grant_refresh_token = $5,
    grant_client_credentials = $6,
    consent_policy = $7,
    token_format = $8,
    token_lifetime = $9,
    updated_at = $10
WHERE id = $1
