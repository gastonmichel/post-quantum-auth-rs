-- Gives a row if the count of the active organizations where a user has the role owner is below
-- the maximum (ORG-4). It is a guard of the list of create_organization (STO-3).
-- Parameters: ? the user, ? the maximum count.
SELECT 1 AS found
WHERE (
    SELECT count(*)
    FROM pqauth_membership_roles AS r
    JOIN pqauth_principals AS pr ON pr.id = r.organization_id
    WHERE r.user_id = ? AND r.role = 'owner' AND pr.deleted_at IS NULL
) < ?
