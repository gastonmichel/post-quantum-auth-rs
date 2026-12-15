-- Locks the user row of a user that is not deleted (OAC-5, STO-19, STO-20). The batch of
-- delete_identity runs it first. Thus two batches of one user run one after the other, and
-- two requests at the same time cannot delete the two last identities.
-- Parameters: $1 the user.
SELECT u.id
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = $1 AND pr.deleted_at IS NULL
FOR UPDATE OF u
