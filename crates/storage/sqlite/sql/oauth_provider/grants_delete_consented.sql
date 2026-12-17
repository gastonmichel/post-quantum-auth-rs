-- Deletes each grant that has the user, the client and the resource of a consent (OAP-7, OAP-12).
-- The batch of delete_consent runs it before it deletes the consent. The cascade deletes the
-- tokens.
-- Parameters: ? the consent, ? the user.
DELETE FROM pqauth_oauth_grants
WHERE id IN (
    SELECT g.id
    FROM pqauth_oauth_grants AS g
    JOIN pqauth_oauth_consents AS c
        ON c.user_id = g.user_id
        AND c.client_id = g.client_id
        AND c.resource_id IS g.resource_id
    WHERE c.id = ? AND c.user_id = ?
)
