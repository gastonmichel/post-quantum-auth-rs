-- Lists the members of an active organization with their roles, in the sequence of the time and
-- the identifier (ORG-1, API-8). Each row has one role. The rows of one member are together.
-- The limit applies to the members, not to the rows. A deleted user does not come back.
-- D1 accepts no parameter above 2^53 - 1 (STO-4). Thus the time before each member is in the SQL.
-- Parameters: ? the organization, ? the time and ? the user of the last member of the page
-- before, or null and an empty text, ? the maximum count of members.
SELECT u.id, u.name, u.email, page.created_at, r.role AS "role?"
FROM (
    SELECT m.organization_id, m.user_id, m.created_at
    FROM pqauth_memberships AS m
    JOIN pqauth_principals AS op ON op.id = m.organization_id
    JOIN pqauth_principals AS up ON up.id = m.user_id
    WHERE m.organization_id = ?
        AND (m.created_at, m.user_id) > (coalesce(?, -9223372036854775807), ?)
        AND op.deleted_at IS NULL AND up.deleted_at IS NULL
    ORDER BY m.created_at, m.user_id
    LIMIT ?
) AS page
JOIN pqauth_users AS u ON u.id = page.user_id
LEFT JOIN pqauth_membership_roles AS r
    ON r.organization_id = page.organization_id AND r.user_id = page.user_id
ORDER BY page.created_at, u.id, r.role
