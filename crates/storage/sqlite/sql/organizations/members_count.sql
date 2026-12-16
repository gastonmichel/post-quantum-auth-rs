-- Counts the members of an active organization who are not deleted (API-8, STO-19).
-- Parameters: ? the organization.
SELECT count(*) AS "members!: i64"
FROM pqauth_memberships AS m
JOIN pqauth_principals AS op ON op.id = m.organization_id
JOIN pqauth_principals AS up ON up.id = m.user_id
WHERE m.organization_id = ? AND op.deleted_at IS NULL AND up.deleted_at IS NULL
