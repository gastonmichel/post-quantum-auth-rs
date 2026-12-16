-- Locks the principal of a user who is not deleted (ORG-4, STO-19). The batch of
-- create_organization runs it first. Thus two creations of one user run one after the other,
-- and the second one counts the organization of the first one.
-- Parameters: $1 the user.
SELECT id FROM pqauth_principals
WHERE id = $1 AND kind = 'user' AND deleted_at IS NULL
FOR NO KEY UPDATE
