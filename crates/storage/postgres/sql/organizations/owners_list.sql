-- Lists the owners of an active organization who are not deleted (AKY-3, STO-19).
-- Parameters: $1 the organization.
SELECT u.id, u.name, u.email, u.email_verified_at
FROM pqauth_membership_roles AS r
JOIN pqauth_users AS u ON u.id = r.user_id
JOIN pqauth_principals AS op ON op.id = r.organization_id
JOIN pqauth_principals AS up ON up.id = r.user_id
WHERE r.organization_id = $1 AND r.role = 'owner'
    AND op.deleted_at IS NULL AND up.deleted_at IS NULL
ORDER BY u.id
