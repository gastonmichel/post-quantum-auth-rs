-- Gives the address of a user that is not deleted (CRD-6). The batch of set_email runs it
-- first. The batch holds the write lock of the database from its start. Thus the batch
-- gives the address that its write replaced (STO-3, STO-19, STO-20).
-- Parameters: ? the user.
SELECT u.email
FROM pqauth_users AS u
WHERE u.id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = u.id AND pr.deleted_at IS NULL
    )
