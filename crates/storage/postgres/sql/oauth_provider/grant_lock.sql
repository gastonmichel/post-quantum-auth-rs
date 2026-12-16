-- Locks a grant that is not revoked (OAP-12, STO-3). A revocation waits for this batch. If the
-- revocation came first, this statement waits, and then it gives no row.
-- Parameters: $1 the grant.
SELECT id FROM pqauth_oauth_grants WHERE id = $1 AND revoked_at IS NULL FOR UPDATE
