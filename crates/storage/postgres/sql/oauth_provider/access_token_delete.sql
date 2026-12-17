-- Deletes an opaque access token of a client (OAP-13, ARC-6). Its scopes go with it. The grant
-- stays.
-- Parameters: $1 the digest of the token, $2 the client.
DELETE FROM pqauth_oauth_access_tokens WHERE digest = $1 AND client_id = $2
