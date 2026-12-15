-- Lists the active organizations of a user with the roles of the user, in the sequence of the
-- identifiers (ORG-1, API-8). Each row has one role. The rows of one organization are
-- together. The limit applies to the organizations, not to the rows.
-- Parameters: $1 the user, $2 the last identifier of the page before or null, $3 the maximum
-- count of organizations.
SELECT
    o.id, o.name, o.slug, o.logo_url, o.created_at, o.updated_at, r.role AS "role?"
FROM (
    SELECT m.organization_id
    FROM pqauth_memberships AS m
    JOIN pqauth_principals AS op ON op.id = m.organization_id
    JOIN pqauth_principals AS up ON up.id = m.user_id
    WHERE m.user_id = $1 AND ($2::uuid IS NULL OR m.organization_id > $2)
        AND op.deleted_at IS NULL AND up.deleted_at IS NULL
    ORDER BY m.organization_id
    LIMIT $3
) AS page
JOIN pqauth_organizations AS o ON o.id = page.organization_id
LEFT JOIN pqauth_membership_roles AS r ON r.organization_id = o.id AND r.user_id = $1
ORDER BY o.id, r.role COLLATE "C"
