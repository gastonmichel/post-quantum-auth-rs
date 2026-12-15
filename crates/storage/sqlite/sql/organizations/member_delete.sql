-- Deletes the membership of a user (ORG-4). The cascade deletes the roles (STO-14).
-- Parameters: ? the organization, ? the user.
DELETE FROM pqauth_memberships WHERE organization_id = ? AND user_id = ?
