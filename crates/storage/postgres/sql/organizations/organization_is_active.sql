-- Tells if an organization exists and is not deleted (STO-19).
-- Parameters: $1 the organization.
SELECT EXISTS (
    SELECT 1 FROM pqauth_principals
    WHERE id = $1 AND kind = 'organization' AND deleted_at IS NULL
) AS "active!"
