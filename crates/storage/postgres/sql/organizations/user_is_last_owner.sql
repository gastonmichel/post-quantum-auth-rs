-- Tells if a user is the last owner of an active organization (ORG-4). The batch of
-- delete_user runs it after user_owned_lock.sql. Thus it sees each change that committed
-- before the locks.
-- Parameters: $1 the user.
SELECT EXISTS (
    SELECT 1
    FROM pqauth_membership_roles AS r
    JOIN pqauth_organizations AS o ON o.id = r.organization_id
    JOIN pqauth_principals AS op ON op.id = o.id
    WHERE r.user_id = $1 AND r.role = 'owner' AND o.owner_count <= 1
        AND op.deleted_at IS NULL
) AS "last!"
