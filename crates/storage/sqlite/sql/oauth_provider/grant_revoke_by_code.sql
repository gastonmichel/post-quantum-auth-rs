-- Revokes the grant of a code that a client sent again (OAP-12). It changes no row if the grant
-- is revoked.
-- Parameters: ? the time now, ? the challenge of the code.
UPDATE pqauth_oauth_grants SET revoked_at = ? WHERE code_id = ? AND revoked_at IS NULL
