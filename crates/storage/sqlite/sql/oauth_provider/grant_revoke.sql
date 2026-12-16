-- Revokes a grant (OAP-12). It changes no row if the grant is revoked.
-- Parameters: ? the time now, ? the grant.
UPDATE pqauth_oauth_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL
