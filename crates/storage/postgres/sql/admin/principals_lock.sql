-- Locks the principals of the user and of the administrator, in the sequence of their
-- identifiers (ADM-1, STO-19). Each batch of an administrator runs it first. Thus a different
-- change of the roles or of the ban, a deletion, and the write of a session (session_create.sql)
-- wait for the batch.
-- Parameters: $1 the principals.
SELECT id FROM pqauth_principals
WHERE id = ANY($1) AND deleted_at IS NULL
ORDER BY id
FOR NO KEY UPDATE
