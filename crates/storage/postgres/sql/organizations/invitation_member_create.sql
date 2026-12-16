-- Writes the membership of a person who accepted an invitation (ORG-3). It writes no row for a
-- person who is a member. The batch then writes the roles.
-- Parameters: $1 the organization, $2 the user, $3 the time.
INSERT INTO pqauth_memberships (organization_id, user_id, source, created_at)
VALUES ($1, $2, 'invitation', $3)
ON CONFLICT (organization_id, user_id) DO NOTHING
