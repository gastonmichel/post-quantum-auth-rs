-- Writes a new organization with one owner (ORG-1, ORG-4). It writes no row if an organization
-- has the slug, also a deleted one. The batch writes the principal first.
-- Parameters: ? the organization, ? the name, ? the slug, ? the address of the logo or null,
-- ? the time of creation, ? the same time.
INSERT INTO pqauth_organizations (
    id, kind, name, slug, logo_url, owner_count, created_at, updated_at
)
VALUES (?, 'organization', ?, ?, ?, 1, ?, ?)
ON CONFLICT (slug) DO NOTHING
