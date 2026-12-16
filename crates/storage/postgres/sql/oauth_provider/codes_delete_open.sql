-- Deletes each code of a user and a client for one resource that no caller consumed (OAP-7). The
-- batch of delete_consent runs it. The cascade deletes the flow rows of the codes. A consumed
-- code stays until the cleanup, because the token endpoint must see a second use of it.
-- Parameters: $1 the user, $2 the client, $3 the resource or null for the issuer.
DELETE FROM pqauth_challenges AS c
USING pqauth_oauth_authorization_codes AS o
WHERE o.challenge_id = c.id
    AND c.user_id = $1
    AND c.consumed_at IS NULL
    AND o.client_id = $2
    AND o.resource_id IS NOT DISTINCT FROM $3
