-- Claims an open invitation for the active user with the verified address (ORG-3). It changes no
-- row if the invitation is not open, or if it is for a different address. Thus two acceptances
-- at the same time give one member.
-- Parameters: ? the invitation, ? the organization, ? the time now, ? the user.
UPDATE pqauth_invitations SET status = 'accepted'
WHERE id = ? AND organization_id = ? AND status = 'pending' AND expires_at > ?
    AND email_normalized = (
        SELECT u.email_normalized FROM pqauth_users AS u
        JOIN pqauth_principals AS p ON p.id = u.id
        WHERE u.id = ? AND u.email_verified_at IS NOT NULL AND p.deleted_at IS NULL
    )
