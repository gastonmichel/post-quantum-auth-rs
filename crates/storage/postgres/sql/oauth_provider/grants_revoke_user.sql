-- Revokes all grants of a user (OAP-12). The user can be deleted.
-- Parameters: $1 the user, $2 the time now.
UPDATE pqauth_oauth_grants SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL
