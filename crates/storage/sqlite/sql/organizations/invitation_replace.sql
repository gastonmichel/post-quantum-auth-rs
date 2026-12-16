-- Cancels the pending invitation of an organization to an address, before a new one (ORG-3).
-- The partial unique index permits one. An invitation that expired is also pending.
-- Parameters: ? the organization, ? the lowercase form of the address.
UPDATE pqauth_invitations SET status = 'canceled'
WHERE organization_id = ? AND email_normalized = ? AND status = 'pending'
RETURNING id
