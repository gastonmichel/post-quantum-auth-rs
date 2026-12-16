-- Revokes the grant of a code that a client sent again (OAP-12). It changes no row if the grant
-- is revoked.
-- Parameters: $1 the challenge of the code, $2 the time now.
UPDATE pqauth_oauth_grants SET revoked_at = $2 WHERE code_id = $1 AND revoked_at IS NULL
