-- Deletes an opaque access token of a client (OAP-13, ARC-6). Its scopes go with it. The grant
-- stays.
-- Parameters: ? the digest of the token, ? the client.
DELETE FROM pqauth_oauth_access_tokens WHERE digest = ? AND client_id = ?
