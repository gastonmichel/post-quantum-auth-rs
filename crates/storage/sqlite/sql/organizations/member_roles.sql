-- Reads the roles of a member in the batch of a change (ORG-4). The store compares them with
-- the roles that the feature examined. Each row has one role. A deleted organization, a
-- deleted user and a user who is not a member give no row.
-- Parameters: ? the organization, ? the user.
SELECT r.role AS "role?"
FROM pqauth_memberships AS m
JOIN pqauth_principals AS op ON op.id = m.organization_id
JOIN pqauth_principals AS up ON up.id = m.user_id
LEFT JOIN pqauth_membership_roles AS r
    ON r.organization_id = m.organization_id AND r.user_id = m.user_id
WHERE m.organization_id = ? AND m.user_id = ?
    AND op.deleted_at IS NULL AND up.deleted_at IS NULL
ORDER BY r.role
