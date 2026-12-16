-- Finds a resource, only if it did not change after the feature read it (OAP-7).
-- Parameters: ? the resource, ? the time of the last change that the feature read.
SELECT id FROM pqauth_oauth_resources WHERE id = ? AND updated_at = ?
