-- Gives a row if a user is not the last owner of an active organization (ORG-4). It is a guard of
-- the list of delete_user, before the change of a count (STO-3).
-- Parameters: ? the user.
SELECT 1 AS found
WHERE NOT EXISTS (
    SELECT 1
    FROM pqauth_membership_roles AS r
    JOIN pqauth_organizations AS o ON o.id = r.organization_id
    JOIN pqauth_principals AS op ON op.id = o.id
    WHERE r.user_id = ? AND r.role = 'owner' AND o.owner_count <= 1
        AND op.deleted_at IS NULL
)
