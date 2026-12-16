-- Finds the preferred organization of a session, if the organization is active and the user is
-- a member at this time (ORG-2). The row can stay after the membership ends.
-- Parameters: $1 the session.
SELECT so.organization_id
FROM pqauth_session_organizations AS so
JOIN pqauth_sessions AS s ON s.id = so.session_id
JOIN pqauth_memberships AS m
    ON m.organization_id = so.organization_id AND m.user_id = s.user_id
JOIN pqauth_principals AS op ON op.id = m.organization_id
JOIN pqauth_principals AS up ON up.id = m.user_id
WHERE so.session_id = $1 AND op.deleted_at IS NULL AND up.deleted_at IS NULL
