-- Lists the open invitations to an address as invitation_find_open.sql gives them, in the
-- sequence of the identifiers (ORG-3, API-8). The limit applies to the invitations, not to the
-- rows.
-- Parameters: $1 the lowercase form of the address, $2 the time now, $3 the last invitation of the
-- page before, or null, $4 the maximum count of invitations.
SELECT
    i.id, i.email_normalized, i.created_at, i.expires_at, o.id AS organization_id,
    o.name AS organization_name, o.slug, o.logo_url, o.created_at AS organization_created_at,
    o.updated_at AS organization_updated_at, u.id AS inviter_id, u.name AS inviter_name,
    r.role AS "role?", ir.role AS "inviter_role?"
FROM (
    SELECT i.id, i.organization_id, i.email_normalized, i.inviter_id, i.created_at, i.expires_at
    FROM pqauth_invitations AS i
    JOIN pqauth_memberships AS m
        ON m.organization_id = i.organization_id AND m.user_id = i.inviter_id
    JOIN pqauth_principals AS op ON op.id = i.organization_id
    JOIN pqauth_principals AS up ON up.id = i.inviter_id
    WHERE i.email_normalized = $1 AND i.status = 'pending' AND i.expires_at > $2
        AND ($3::uuid IS NULL OR i.id > $3)
        AND op.deleted_at IS NULL AND up.deleted_at IS NULL
    ORDER BY i.id
    LIMIT $4
) AS i
JOIN pqauth_organizations AS o ON o.id = i.organization_id
JOIN pqauth_users AS u ON u.id = i.inviter_id
LEFT JOIN pqauth_invitation_roles AS r ON r.invitation_id = i.id
LEFT JOIN pqauth_membership_roles AS ir
    ON ir.organization_id = i.organization_id AND ir.user_id = i.inviter_id
ORDER BY i.id, r.role COLLATE "C", ir.role COLLATE "C"
