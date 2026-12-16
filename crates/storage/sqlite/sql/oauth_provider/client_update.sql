-- Changes the values of a client (OAP-11). The batch compares the client first. The secret, the
-- subject type and the time of creation do not change.
-- Parameters: ? the name, ? the authentication method, ? the authorization code grant, ? the
-- refresh grant, ? the client credentials grant, ? the consent policy, ? the token format or
-- null, ? the token lifetime or null, ? the time now, ? the client.
UPDATE pqauth_oauth_clients
SET
    name = ?,
    auth_method = ?,
    grant_authorization_code = ?,
    grant_refresh_token = ?,
    grant_client_credentials = ?,
    consent_policy = ?,
    token_format = ?,
    token_lifetime = ?,
    updated_at = ?
WHERE id = ?
