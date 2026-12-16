-- Deletes each role of a member (ORG-4). The batch then writes the new roles.
-- Parameters: $1 the organization, $2 the user.
DELETE FROM pqauth_membership_roles WHERE organization_id = $1 AND user_id = $2
