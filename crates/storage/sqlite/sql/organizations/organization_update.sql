-- Changes the given fields of an organization, but not the slug (ORG-1). The list examines the
-- caller first. Then organization_slug_update.sql writes the slug.
-- Parameters: ? the name or null to keep it, ? 1 to write the logo, ? the address of the logo or
-- null, ? the time now, ? the organization.
UPDATE pqauth_organizations
SET
    name = coalesce(?, name),
    logo_url = CASE WHEN ? THEN ? ELSE logo_url END,
    updated_at = ?
WHERE id = ?
