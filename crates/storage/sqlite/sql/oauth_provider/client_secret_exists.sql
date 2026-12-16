-- Examines if a digest is the digest of the secret of a client (OAP-11, CRY-5).
-- Parameters: ? the client, ? the digest.
SELECT EXISTS (
    SELECT 1 FROM pqauth_oauth_clients WHERE id = ? AND secret_digest = ?
) AS "exists!: bool"
