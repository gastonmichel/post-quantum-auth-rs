-- Claims an open invitation for the active user with the verified address (ORG-3). It changes no
-- row if the invitation is not open, or if it is for a different address. Thus two acceptances
-- at the same time give one member.
-- Parameters: $1 the invitation, $2 the organization, $3 the time now, $4 the user.
UPDATE pqauth_invitations SET status = 'accepted'
WHERE id = $1 AND organization_id = $2 AND status = 'pending' AND expires_at > $3
    AND email_normalized = (
        SELECT u.email_normalized FROM pqauth_users AS u
        JOIN pqauth_principals AS p ON p.id = u.id
        WHERE u.id = $4 AND u.email_verified_at IS NOT NULL AND p.deleted_at IS NULL
    )
