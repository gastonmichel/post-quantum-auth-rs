-- Gives the count of the owners of an organization, also of a deleted one (ORG-4).
-- Parameters: ? the organization.
SELECT owner_count FROM pqauth_organizations WHERE id = ?
