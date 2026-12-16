-- Writes the membership of a person who accepted an invitation (ORG-3). It writes no row for a
-- person who is a member. The batch then writes the roles.
-- Parameters: ? the organization, ? the user, ? the time.
INSERT INTO pqauth_memberships (organization_id, user_id, source, created_at)
VALUES (?, ?, 'invitation', ?)
ON CONFLICT (organization_id, user_id) DO NOTHING
