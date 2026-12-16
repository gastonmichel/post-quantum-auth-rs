-- Writes a consent (OAP-7). The batch found no consent for the same user, client and resource. It
-- writes the scopes after it, in the same transaction.
-- Parameters: ? the consent, ? the user, ? the client, ? the resource or null for the issuer,
-- ? the time now, ? the time now.
INSERT INTO pqauth_oauth_consents (
    id, user_id, client_id, resource_id, created_at, updated_at
)
VALUES (?, ?, ?, ?, ?, ?)
