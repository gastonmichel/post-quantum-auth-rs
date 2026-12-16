-- Replaces the digest of the secret of a confidential client (OAP-11). It writes nothing if the
-- last change of the client is not the change that the feature read (ARC-6).
-- Parameters: $1 the client, $2 the time of the last change that the feature read, $3 the new
-- digest, $4 the time now.
UPDATE pqauth_oauth_clients
SET secret_digest = $3, updated_at = $4
WHERE id = $1 AND updated_at = $2 AND auth_method <> 'none'
