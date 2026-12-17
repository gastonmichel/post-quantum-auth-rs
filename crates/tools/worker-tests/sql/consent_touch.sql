-- Sets the time of the last change of a consent, after the batch added a scope to it (OAP-7).
-- Parameters: ? the time now, ? the consent.
UPDATE pqauth_oauth_consents SET updated_at = ? WHERE id = ?
