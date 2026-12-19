-- Deletes each code that no caller consumed and that has the user, the client and the resource of
-- a consent (OAP-7). The batch of delete_consent runs it before it deletes the consent. The
-- cascade deletes the flow rows of the codes. A consumed code stays until the cleanup, because the
-- token endpoint must see a second use of it.
-- Parameters: ? the user, ? the consent, ? the user.
DELETE FROM pqauth_challenges
WHERE user_id = ?
    AND consumed_at IS NULL
    AND id IN (
        SELECT o.challenge_id
        FROM pqauth_oauth_authorization_codes AS o
        JOIN pqauth_oauth_consents AS c
            ON c.client_id = o.client_id AND c.resource_id IS o.resource_id
        WHERE c.id = ? AND c.user_id = ?
    )
