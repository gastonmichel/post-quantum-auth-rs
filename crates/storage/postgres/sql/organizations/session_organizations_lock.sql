-- Locks each preference of a session for an organization, in the sequence of the sessions
-- (ORG-2, STO-19). The batch of purge_organization runs it before organization_purge.sql. The
-- deletion of a user locks these rows and then the organization (user_owned_lock.sql). Thus the
-- purge and the deletion do not wait for each other in a cycle.
-- Parameters: $1 the organization.
SELECT session_id FROM pqauth_session_organizations
WHERE organization_id = $1
ORDER BY session_id
FOR UPDATE
