-- Lists the members of an active organization with their roles, in the sequence of the time and
-- the identifier (ORG-1, API-8). Each row has one role. The rows of one member are together.
-- The limit applies to the members, not to the rows. A deleted user does not come back.
-- Parameters: $1 the organization, $2 the time and $3 the user of the last member of the page
-- before, or null, $4 the maximum count of members.
SELECT u.id, u.name, u.email, page.created_at, r.role AS "role?"
FROM (
    SELECT m.user_id, m.created_at
    FROM pqauth_memberships AS m
    JOIN pqauth_principals AS op ON op.id = m.organization_id
    JOIN pqauth_principals AS up ON up.id = m.user_id
    WHERE m.organization_id = $1
        AND ($2::timestamptz IS NULL OR (m.created_at, m.user_id) > ($2, $3::uuid))
        AND op.deleted_at IS NULL AND up.deleted_at IS NULL
    ORDER BY m.created_at, m.user_id
    LIMIT $4
) AS page
JOIN pqauth_users AS u ON u.id = page.user_id
LEFT JOIN pqauth_membership_roles AS r ON r.organization_id = $1 AND r.user_id = u.id
ORDER BY page.created_at, u.id, r.role COLLATE "C"
