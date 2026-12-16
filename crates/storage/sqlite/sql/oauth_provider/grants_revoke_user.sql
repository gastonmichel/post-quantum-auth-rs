-- Revokes all grants of a user (OAP-12). The user can be deleted.
-- Parameters: ? the time now, ? the user.
UPDATE pqauth_oauth_grants SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL
