-- Deletes a consent of a user (OAP-7). The cascade deletes its scopes (STO-14).
-- Parameters: $1 the consent, $2 the user.
DELETE FROM pqauth_oauth_consents WHERE id = $1 AND user_id = $2
