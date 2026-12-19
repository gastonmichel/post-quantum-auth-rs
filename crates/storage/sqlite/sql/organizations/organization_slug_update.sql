-- Writes the slug of an organization (ORG-1, ORG-4). It changes no row if a different
-- organization has the slug, also a deleted one.
-- Parameters: ? the slug, ? the organization, ? the slug.
UPDATE pqauth_organizations SET slug = ?
WHERE id = ? AND NOT EXISTS (
    SELECT 1 FROM pqauth_organizations AS o
    WHERE o.slug = ? AND o.id <> pqauth_organizations.id
)
