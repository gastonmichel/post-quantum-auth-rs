-- Finds an active organization with the roles of one of its members (ORG-1, STO-15). Each row
-- has the same organization and one role. A user who is not a member gets no row.
-- Parameters: $1 the organization, $2 the user.
SELECT
    o.id, o.name, o.slug, o.logo_url, o.created_at, o.updated_at, r.role AS "role?"
FROM pqauth_memberships AS m
JOIN pqauth_organizations AS o ON o.id = m.organization_id
JOIN pqauth_principals AS op ON op.id = m.organization_id
JOIN pqauth_principals AS up ON up.id = m.user_id
LEFT JOIN pqauth_membership_roles AS r
    ON r.organization_id = m.organization_id AND r.user_id = m.user_id
WHERE m.organization_id = $1 AND m.user_id = $2
    AND op.deleted_at IS NULL AND up.deleted_at IS NULL
ORDER BY r.role COLLATE "C"
