-- Gives a row if a user is a member with exactly the roles that the feature examined (ORG-4). It
-- is a guard of the list of each change (STO-3). A deleted organization, a deleted user and a
-- user who is not a member give no row. Each role is in its hexadecimal form. Thus a comma is
-- always between two roles.
-- Parameters: ? the organization, ? the user, ? the roles in alphabetical sequence, or an empty
-- text.
SELECT 1 AS found
FROM pqauth_memberships AS m
JOIN pqauth_principals AS op ON op.id = m.organization_id
JOIN pqauth_principals AS up ON up.id = m.user_id
WHERE m.organization_id = ? AND m.user_id = ?
    AND op.deleted_at IS NULL AND up.deleted_at IS NULL
    AND coalesce((
        SELECT group_concat(hex(r.role), ',' ORDER BY r.role)
        FROM pqauth_membership_roles AS r
        WHERE r.organization_id = m.organization_id AND r.user_id = m.user_id
    ), '') = ?
