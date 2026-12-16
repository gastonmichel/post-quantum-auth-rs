-- Changes the given fields of an organization (ORG-1). The batch examines the caller
-- first. The unique constraint refuses a slug that exists.
-- Parameters: ? the name or null to keep it, ? the slug or null to keep it, ? 1 to write the
-- logo, ? the address of the logo or null, ? the time now, ? the organization.
UPDATE pqauth_organizations
SET
    name = coalesce(?, name),
    slug = coalesce(?, slug),
    logo_url = CASE WHEN ? THEN ? ELSE logo_url END,
    updated_at = ?
WHERE id = ?
