-- Finds a grant that is not revoked (OAP-12). The batch is one transaction.
-- Parameters: ? the grant.
SELECT id FROM pqauth_oauth_grants WHERE id = ? AND revoked_at IS NULL
