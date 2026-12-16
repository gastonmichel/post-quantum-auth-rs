-- Cancels a pending invitation (ORG-3). It changes no row for a different state.
-- Parameters: $1 the organization, $2 the invitation.
UPDATE pqauth_invitations SET status = 'canceled'
WHERE organization_id = $1 AND id = $2 AND status = 'pending'
