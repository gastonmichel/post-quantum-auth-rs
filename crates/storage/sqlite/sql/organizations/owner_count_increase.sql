-- Adds one owner to the count of an organization (ORG-4).
-- Parameters: ? the organization.
UPDATE pqauth_organizations SET owner_count = owner_count + 1 WHERE id = ?
