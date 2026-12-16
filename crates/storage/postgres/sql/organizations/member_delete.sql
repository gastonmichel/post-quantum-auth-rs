-- Deletes the membership of a user (ORG-4). The cascade deletes the roles (STO-14).
-- Parameters: $1 the organization, $2 the user.
DELETE FROM pqauth_memberships WHERE organization_id = $1 AND user_id = $2
