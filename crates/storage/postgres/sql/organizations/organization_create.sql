-- Writes a new organization with one owner (ORG-1, ORG-4). It writes no row if an organization
-- has the slug, also a deleted one. The batch writes the principal first.
-- Parameters: $1 the organization, $2 the name, $3 the slug, $4 the address of the logo or
-- null, $5 the time of creation.
INSERT INTO pqauth_organizations (
    id, kind, name, slug, logo_url, owner_count, created_at, updated_at
)
VALUES ($1, 'organization', $2, $3, $4, 1, $5, $5)
ON CONFLICT (slug) DO NOTHING
