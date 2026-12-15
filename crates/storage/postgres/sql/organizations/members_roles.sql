-- Reads the roles of the caller and of the member after the locks of the batch (ORG-4). The
-- store compares them with the roles that the feature examined. Each row has one role. A user
-- who is not a member has no row.
-- Parameters: $1 the organization, $2 the users.
SELECT m.user_id, r.role AS "role?"
FROM pqauth_memberships AS m
LEFT JOIN pqauth_membership_roles AS r
    ON r.organization_id = m.organization_id AND r.user_id = m.user_id
WHERE m.organization_id = $1 AND m.user_id = ANY($2)
ORDER BY m.user_id, r.role COLLATE "C"
