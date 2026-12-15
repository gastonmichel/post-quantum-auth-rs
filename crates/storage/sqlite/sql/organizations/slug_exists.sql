-- Tells if an organization has a slug, also a deleted organization (ORG-4).
-- Parameters: ? the slug.
SELECT EXISTS (SELECT 1 FROM pqauth_organizations WHERE slug = ?) AS "exists!: i64"
