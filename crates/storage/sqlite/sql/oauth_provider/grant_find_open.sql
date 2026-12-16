-- Finds a grant that is not revoked (OAP-12). The transaction has the write lock.
-- Parameters: ? the grant.
SELECT id FROM pqauth_oauth_grants WHERE id = ? AND revoked_at IS NULL
