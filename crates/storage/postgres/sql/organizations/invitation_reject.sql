-- Rejects an open invitation for the active user with the verified address (ORG-3). It changes no
-- row if the invitation is not open, or if it is for a different address. It also changes no row
-- if the organization is deleted, or if the inviter is not an active member (STO-19).
-- Parameters: $1 the invitation, $2 the time now, $3 the user.
UPDATE pqauth_invitations SET status = 'rejected'
WHERE id = $1 AND status = 'pending' AND expires_at > $2
    AND email_normalized = (
        SELECT u.email_normalized FROM pqauth_users AS u
        JOIN pqauth_principals AS p ON p.id = u.id
        WHERE u.id = $3 AND u.email_verified_at IS NOT NULL AND p.deleted_at IS NULL
    )
    AND EXISTS (
        SELECT 1 FROM pqauth_memberships AS m
        JOIN pqauth_principals AS op ON op.id = m.organization_id
        JOIN pqauth_principals AS up ON up.id = m.user_id
        WHERE m.organization_id = pqauth_invitations.organization_id
            AND m.user_id = pqauth_invitations.inviter_id
            AND op.deleted_at IS NULL AND up.deleted_at IS NULL
    )
