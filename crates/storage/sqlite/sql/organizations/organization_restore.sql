-- Clears the soft delete of an organization (STO-19). The batch then examines the count of the
-- owners (ORG-4).
-- This statement reads a deleted organization. Thus it is in the list of exceptions.
-- Parameters: ? the organization.
UPDATE pqauth_principals SET deleted_at = NULL
WHERE id = ? AND kind = 'organization' AND deleted_at IS NOT NULL
