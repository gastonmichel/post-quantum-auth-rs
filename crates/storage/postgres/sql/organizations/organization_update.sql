-- Changes the given fields of an organization (ORG-1). The batch locks the organization and
-- examines the caller first. The unique constraint refuses a slug that exists.
-- Parameters: $1 the organization, $2 the name or null to keep it, $3 the slug or null to keep
-- it, $4 true to write the logo, $5 the address of the logo or null, $6 the time now.
UPDATE pqauth_organizations
SET
    name = coalesce($2::text, name),
    slug = coalesce($3::text, slug),
    logo_url = CASE WHEN $4::boolean THEN $5::text ELSE logo_url END,
    updated_at = $6
WHERE id = $1
