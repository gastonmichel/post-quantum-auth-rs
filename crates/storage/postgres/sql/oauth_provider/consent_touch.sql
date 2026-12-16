-- Sets the time of the last change of a consent, after the batch added a scope to it (OAP-7).
-- Parameters: $1 the consent, $2 the time now.
UPDATE pqauth_oauth_consents SET updated_at = $2 WHERE id = $1
