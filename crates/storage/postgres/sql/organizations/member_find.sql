-- Finds one member of an active organization with the roles (ORG-1, STO-15). Each row has the
-- same member and one role. A deleted user does not come back.
-- Parameters: $1 the organization, $2 the user.
SELECT u.id, u.name, u.email, m.created_at, r.role AS "role?"
FROM pqauth_memberships AS m
JOIN pqauth_users AS u ON u.id = m.user_id
JOIN pqauth_principals AS op ON op.id = m.organization_id
JOIN pqauth_principals AS up ON up.id = m.user_id
LEFT JOIN pqauth_membership_roles AS r
    ON r.organization_id = m.organization_id AND r.user_id = m.user_id
WHERE m.organization_id = $1 AND m.user_id = $2
    AND op.deleted_at IS NULL AND up.deleted_at IS NULL
ORDER BY r.role COLLATE "C"
