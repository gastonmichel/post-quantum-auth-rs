-- Cancels the pending invitation of an organization to an address, before a new one (ORG-3).
-- The partial unique index permits one. An invitation that expired is also pending.
-- Parameters: $1 the organization, $2 the lowercase form of the address.
UPDATE pqauth_invitations SET status = 'canceled'
WHERE organization_id = $1 AND email_normalized = $2 AND status = 'pending'
RETURNING id
