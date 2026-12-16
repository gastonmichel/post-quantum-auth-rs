-- Finds an open invitation by its identifier or by the digest of its token, with its active
-- organization and its inviter, who is an active member (ORG-3, STO-15). Each row has one role of
-- the invitation and one role of the inviter.
-- Parameters: $1 the invitation or null, $2 the digest or null, $3 the time now.
SELECT
    i.id, i.email_normalized, i.created_at, i.expires_at, o.id AS organization_id,
    o.name AS organization_name, o.slug, o.logo_url, o.created_at AS organization_created_at,
    o.updated_at AS organization_updated_at, u.id AS inviter_id, u.name AS inviter_name,
    r.role AS "role?", ir.role AS "inviter_role?"
FROM pqauth_invitations AS i
JOIN pqauth_memberships AS m
    ON m.organization_id = i.organization_id AND m.user_id = i.inviter_id
JOIN pqauth_principals AS op ON op.id = i.organization_id
JOIN pqauth_principals AS up ON up.id = i.inviter_id
JOIN pqauth_organizations AS o ON o.id = i.organization_id
JOIN pqauth_users AS u ON u.id = i.inviter_id
LEFT JOIN pqauth_invitation_roles AS r ON r.invitation_id = i.id
LEFT JOIN pqauth_membership_roles AS ir
    ON ir.organization_id = i.organization_id AND ir.user_id = i.inviter_id
WHERE (i.id = $1 OR i.token_digest = $2) AND i.status = 'pending' AND i.expires_at > $3
    AND op.deleted_at IS NULL AND up.deleted_at IS NULL
ORDER BY i.id, r.role COLLATE "C", ir.role COLLATE "C"
