-- Marks a user as deleted, and deletes its sessions and its known devices, in one
-- statement (STO-3, STO-19, CRD-10). The soft delete is on the principal (STO-20).
-- The deletes run only if the update marked the principal.
-- Parameters: $1 the identifier of the user, $2 the time of the deletion.
-- Returns the identifier of the user, or no row if no user that is not deleted exists.
WITH principal AS (
    UPDATE pqauth_principals SET deleted_at = $2
    WHERE id = $1 AND kind = 'user' AND deleted_at IS NULL
    RETURNING id
),
sessions AS (
    DELETE FROM pqauth_sessions WHERE user_id IN (SELECT id FROM principal)
),
devices AS (
    DELETE FROM pqauth_devices WHERE user_id IN (SELECT id FROM principal)
)
SELECT id FROM principal
