-- Locks each organization where a user has the role owner, also the deleted ones, in the
-- sequence of their identifiers (ORG-4). The batches that delete and restore a user run it
-- before they change the counts.
-- Parameters: $1 the user.
SELECT o.id
FROM pqauth_organizations AS o
JOIN pqauth_membership_roles AS r ON r.organization_id = o.id
WHERE r.user_id = $1 AND r.role = 'owner'
ORDER BY o.id
FOR NO KEY UPDATE OF o
