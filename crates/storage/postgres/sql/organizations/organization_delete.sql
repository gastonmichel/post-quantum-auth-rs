-- Marks an organization as deleted (ORG-4, STO-19). The mark is on the principal (STO-20). The
-- members, the roles and the API keys stay.
-- Parameters: $1 the organization, $2 the time of the deletion.
UPDATE pqauth_principals SET deleted_at = $2
WHERE id = $1 AND kind = 'organization' AND deleted_at IS NULL
