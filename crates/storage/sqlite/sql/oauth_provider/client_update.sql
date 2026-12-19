-- Changes the values of a client (OAP-11). It changes no row if a value is not the value that the
-- feature read (ARC-6). The batch compares the lists before it. The secret, the subject type and
-- the time of creation do not change.
-- Parameters: ? the name, ? the authentication method, ? the authorization code grant, ? the
-- refresh grant, ? the client credentials grant, ? the consent policy, ? the token format or
-- null, ? the token lifetime or null, ? the time now, ? the client. Then the values that the
-- feature read: ? the name, ? the authentication method, ? the authorization code grant, ? the
-- refresh grant, ? the client credentials grant, ? the consent policy, ? the subject type, ? the
-- token format or null, ? the token lifetime or null, ? the time of creation, ? the time of the
-- last change.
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
    AND name = ?
    AND auth_method = ?
    AND grant_authorization_code = ?
    AND grant_refresh_token = ?
    AND grant_client_credentials = ?
    AND consent_policy = ?
    AND subject_type = ?
    AND token_format IS ?
    AND token_lifetime IS ?
    AND created_at = ?
    AND updated_at = ?
