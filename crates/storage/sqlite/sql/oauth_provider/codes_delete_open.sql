-- Deletes each code of a user and a client for one resource that no caller consumed (OAP-7). The
-- batch of delete_consent runs it. The cascade deletes the flow rows of the codes. A consumed
-- code stays until the cleanup, because the token endpoint must see a second use of it.
-- Parameters: ? the user, ? the client, ? the resource or null for the issuer.
DELETE FROM pqauth_challenges
WHERE user_id = ?
    AND consumed_at IS NULL
    AND id IN (
        SELECT o.challenge_id FROM pqauth_oauth_authorization_codes AS o
        WHERE o.client_id = ? AND o.resource_id IS ?
    )
