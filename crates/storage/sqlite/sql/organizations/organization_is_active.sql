-- Tells if an organization exists and is not deleted (STO-19).
-- Parameters: ? the organization.
SELECT EXISTS (
    SELECT 1 FROM pqauth_principals
    WHERE id = ? AND kind = 'organization' AND deleted_at IS NULL
) AS "active!: i64"
