-- Locks the user row of a user that is not deleted, and gives its address (CRD-6). The
-- batch of set_email runs it first. Thus two batches of one user run one after the other,
-- and each batch gives the address that its write replaced (STO-3, STO-19, STO-20).
-- Parameters: $1 the user.
SELECT u.email
FROM pqauth_users AS u
WHERE u.id = $1
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = u.id AND pr.deleted_at IS NULL
    )
FOR UPDATE OF u
