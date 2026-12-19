-- Writes a consent, if the user has none for the client and the resource (OAP-7). The batch then
-- adds its scopes. Each of the two unique indexes is a target of the conflict. Thus a duplicate
-- identifier is an error.
-- Parameters: ? the consent, ? the user, ? the client, ? the resource or null for the issuer,
-- ? the time now, ? the time now.
-- Returns a row only for a new consent.
INSERT INTO pqauth_oauth_consents (
    id, user_id, client_id, resource_id, created_at, updated_at
)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (user_id, client_id, resource_id) WHERE resource_id IS NOT NULL DO NOTHING
ON CONFLICT (user_id, client_id) WHERE resource_id IS NULL DO NOTHING
RETURNING id
