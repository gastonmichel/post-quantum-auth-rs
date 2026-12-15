-- Writes one role of a member (ORG-4, STO-11). The batch writes the membership first.
-- Parameters: ? the organization, ? the user, ? the role.
INSERT INTO pqauth_membership_roles (organization_id, user_id, role) VALUES (?, ?, ?)
