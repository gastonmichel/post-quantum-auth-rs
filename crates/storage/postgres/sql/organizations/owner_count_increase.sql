-- Adds one owner to the count of an organization (ORG-4).
-- Parameters: $1 the organization.
UPDATE pqauth_organizations SET owner_count = owner_count + 1 WHERE id = $1
