-- Locks the user row of a user who is not deleted, and gives its name, its address and the time
-- of the verification (ADM-1, ADM-4, STO-19). A batch that depends on these values runs it after
-- the locks of the principals. The change of an address locks only the user row. Thus such a
-- change waits for the batch, or the batch waits for it and then reads its values.
-- Parameters: $1 the user.
SELECT u.email, u.email_verified_at, u.name
FROM pqauth_users AS u
WHERE u.id = $1
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = u.id AND pr.deleted_at IS NULL
    )
FOR UPDATE OF u
