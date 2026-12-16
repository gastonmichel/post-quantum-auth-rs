-- Deletes a consent of a user (OAP-7). The cascade deletes its scopes (STO-14).
-- Parameters: ? the consent, ? the user.
DELETE FROM pqauth_oauth_consents WHERE id = ? AND user_id = ?
