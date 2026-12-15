-- Deletes each role of a member (ORG-4). The batch then writes the new roles.
-- Parameters: ? the organization, ? the user.
DELETE FROM pqauth_membership_roles WHERE organization_id = ? AND user_id = ?
