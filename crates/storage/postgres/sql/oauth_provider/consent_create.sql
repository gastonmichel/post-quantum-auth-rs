-- Writes a consent (OAP-7). The batch locks the user first, and it found no consent for the same
-- user, client and resource. It writes the scopes after it, in the same transaction.
-- Parameters: $1 the consent, $2 the user, $3 the client, $4 the resource or null for the
-- issuer, $5 the time now.
INSERT INTO pqauth_oauth_consents (
    id, user_id, client_id, resource_id, created_at, updated_at
)
VALUES ($1, $2, $3, $4, $5, $5)
