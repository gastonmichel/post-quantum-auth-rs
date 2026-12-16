-- Replaces the digest of the secret of a confidential client (OAP-11). It writes nothing if the
-- last change of the client is not the change that the feature read (ARC-6).
-- Parameters: ? the new digest, ? the time now, ? the client, ? the time of the last change that
-- the feature read.
UPDATE pqauth_oauth_clients
SET secret_digest = ?, updated_at = ?
WHERE id = ? AND updated_at = ? AND auth_method <> 'none'
