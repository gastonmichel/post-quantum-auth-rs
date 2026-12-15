-- Locks the principals of an organization, of the caller and of the member, in the sequence of
-- their identifiers (ORG-4, STO-19). Each batch that changes an organization or a member runs
-- it first. Thus the deletion of one of them waits for the batch, or the batch does not get
-- the row.
-- Parameters: $1 the principals.
SELECT id FROM pqauth_principals
WHERE id = ANY($1) AND deleted_at IS NULL
ORDER BY id
FOR NO KEY UPDATE
