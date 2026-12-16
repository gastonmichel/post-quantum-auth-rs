-- Writes one role of an invitation (ORG-3, STO-11). The batch writes the invitation first.
-- Parameters: ? the invitation, ? the role.
INSERT INTO pqauth_invitation_roles (invitation_id, role) VALUES (?, ?)
