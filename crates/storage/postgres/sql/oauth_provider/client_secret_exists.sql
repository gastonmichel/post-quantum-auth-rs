-- Examines if a digest is the digest of the secret of a client (OAP-11, CRY-5).
-- Parameters: $1 the client, $2 the digest.
SELECT EXISTS (
    SELECT 1 FROM pqauth_oauth_clients WHERE id = $1 AND secret_digest = $2
) AS "exists!"
