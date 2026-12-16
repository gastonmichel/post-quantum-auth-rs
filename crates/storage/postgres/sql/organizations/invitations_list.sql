-- Lists the invitations of an active organization with each state and their roles, in the
-- sequence of the identifiers (ORG-3, API-8). Each row has one role. The limit applies to the
-- invitations, not to the rows.
-- Parameters: $1 the organization, $2 the last invitation of the page before, or null, $3
-- the maximum count of invitations.
SELECT
    page.id, page.organization_id, page.email_normalized, page.inviter_id, page.status,
    page.created_at, page.expires_at, r.role AS "role?"
FROM (
    SELECT
        i.id, i.organization_id, i.email_normalized, i.inviter_id, i.status, i.created_at,
        i.expires_at
    FROM pqauth_invitations AS i
    JOIN pqauth_principals AS op ON op.id = i.organization_id
    WHERE i.organization_id = $1 AND ($2::uuid IS NULL OR i.id > $2) AND op.deleted_at IS NULL
    ORDER BY i.id
    LIMIT $3
) AS page
LEFT JOIN pqauth_invitation_roles AS r ON r.invitation_id = page.id
ORDER BY page.id, r.role COLLATE "C"
