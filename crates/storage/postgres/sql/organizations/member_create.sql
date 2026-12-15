-- Writes the membership of the first owner of an organization (ORG-4). The batch then writes
-- the role.
-- Parameters: $1 the organization, $2 the user, $3 the time.
INSERT INTO pqauth_memberships (organization_id, user_id, source, created_at)
VALUES ($1, $2, 'manual', $3)
