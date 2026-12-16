-- Counts the rows that a purge of a deleted organization removes, in each table of this
-- feature (STO-14, STO-19). The feature of the API keys counts its own tables (STO-2).
-- This statement reads a deleted organization. Thus it is in the list of exceptions.
-- Parameters: ? the organization.
-- Returns one row, or no row if no deleted organization exists.
SELECT
    (SELECT count(*) FROM pqauth_organizations AS o WHERE o.id = pr.id) AS "organizations!: i64",
    (
        SELECT count(*) FROM pqauth_memberships AS m WHERE m.organization_id = pr.id
    ) AS "memberships!: i64",
    (
        SELECT count(*) FROM pqauth_membership_roles AS r WHERE r.organization_id = pr.id
    ) AS "membership_roles!: i64",
    (
        SELECT count(*) FROM pqauth_session_organizations AS s WHERE s.organization_id = pr.id
    ) AS "session_organizations!: i64",
    (
        SELECT count(*) FROM pqauth_invitations AS i WHERE i.organization_id = pr.id
    ) AS "invitations!: i64",
    (
        SELECT count(*) FROM pqauth_invitation_roles AS r
        JOIN pqauth_invitations AS i ON i.id = r.invitation_id
        WHERE i.organization_id = pr.id
    ) AS "invitation_roles!: i64"
FROM pqauth_principals AS pr
WHERE pr.id = ? AND pr.kind = 'organization' AND pr.deleted_at IS NOT NULL
