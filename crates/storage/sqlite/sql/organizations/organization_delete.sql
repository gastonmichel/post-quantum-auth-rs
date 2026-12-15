-- Marks an organization as deleted (ORG-4, STO-19). The mark is on the principal (STO-20). The
-- members, the roles and the API keys stay.
-- Parameters: ? the time of the deletion, ? the organization.
UPDATE pqauth_principals SET deleted_at = ?
WHERE id = ? AND kind = 'organization' AND deleted_at IS NULL
