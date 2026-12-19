-- Gives the source of a member (ORG-1, ORG-3).
-- Parameters: ? the organization, ? the user.
SELECT source FROM pqauth_memberships WHERE organization_id = ? AND user_id = ?
