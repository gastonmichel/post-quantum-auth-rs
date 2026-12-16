-- Counts the active organizations where a user has the role owner (ORG-4).
-- Parameters: $1 the user.
SELECT count(*) AS "owned!"
FROM pqauth_membership_roles AS r
JOIN pqauth_principals AS pr ON pr.id = r.organization_id
WHERE r.user_id = $1 AND r.role = 'owner' AND pr.deleted_at IS NULL
