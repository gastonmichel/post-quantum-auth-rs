-- Gives the count of the owners of an organization, also of a deleted one (ORG-4). The batch of
-- restore_organization reads it after it clears the mark.
-- Parameters: ? the organization.
SELECT owner_count FROM pqauth_organizations WHERE id = ?
