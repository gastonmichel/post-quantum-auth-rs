-- Writes the preferred organization of a session, if the user of the session is a member of
-- the active organization (ORG-2).
-- Parameters: ? the session, ? the organization.
INSERT INTO pqauth_session_organizations (session_id, organization_id)
SELECT s.id, m.organization_id
FROM pqauth_sessions AS s
JOIN pqauth_memberships AS m ON m.user_id = s.user_id
JOIN pqauth_principals AS op ON op.id = m.organization_id
JOIN pqauth_principals AS up ON up.id = m.user_id
WHERE s.id = ? AND m.organization_id = ?
    AND op.deleted_at IS NULL AND up.deleted_at IS NULL
ON CONFLICT (session_id) DO UPDATE SET organization_id = excluded.organization_id
