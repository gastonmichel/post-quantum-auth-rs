-- Cancels a pending invitation (ORG-3). It changes no row for a different state.
-- Parameters: ? the organization, ? the invitation.
UPDATE pqauth_invitations SET status = 'canceled'
WHERE organization_id = ? AND id = ? AND status = 'pending'
