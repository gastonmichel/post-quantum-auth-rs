-- Gives the name, the address and the time of the verification of a user who is not deleted
-- (ADM-1, ADM-4, STO-19). The batch holds the write lock of the database from its start. Thus no
-- different change can come before the write.
-- Parameters: ? the user.
SELECT u.email, u.email_verified_at, u.name
FROM pqauth_users AS u
WHERE u.id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = u.id AND pr.deleted_at IS NULL
    )
