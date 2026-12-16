-- Finds one invitation of an active organization with its roles (ORG-3). Each row has one role.
-- Parameters: $1 the organization, $2 the invitation.
SELECT
    i.id, i.organization_id, i.email_normalized, i.inviter_id, i.status, i.created_at,
    i.expires_at, r.role AS "role?"
FROM pqauth_invitations AS i
JOIN pqauth_principals AS op ON op.id = i.organization_id
LEFT JOIN pqauth_invitation_roles AS r ON r.invitation_id = i.id
WHERE i.organization_id = $1 AND i.id = $2 AND op.deleted_at IS NULL
ORDER BY r.role COLLATE "C"
