-- Removes one owner from the count of an organization, but not the last one (ORG-4). The batch
-- stops if this statement changes no row.
-- Parameters: ? the organization.
UPDATE pqauth_organizations SET owner_count = owner_count - 1
WHERE id = ? AND owner_count > 1
