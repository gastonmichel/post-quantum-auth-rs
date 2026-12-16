-- Finds a consent of a user, one row for each scope (OAP-7, STO-15). A consent of a different
-- user gives no row.
-- Parameters: ? the consent, ? the user.
SELECT
    c.id, c.user_id, c.client_id, c.resource_id, c.created_at, c.updated_at,
    s.scope AS "scope?"
FROM pqauth_oauth_consents AS c
LEFT JOIN pqauth_oauth_consent_scopes AS s ON s.consent_id = c.id
WHERE c.id = ? AND c.user_id = ?
ORDER BY s.scope
