-- Revokes a grant (OAP-12). It changes no row if the grant is revoked.
-- Parameters: $1 the grant, $2 the time now.
UPDATE pqauth_oauth_grants SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL
