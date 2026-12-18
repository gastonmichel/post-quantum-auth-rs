-- Gives a row if a user who is not deleted still has the name, the address and the time of the
-- verification that the feature read (ADM-1, ADM-4, STO-3, STO-19). It is a guard. Each of the
-- three values can be NULL.
-- Parameters: ? the user, ? the address or NULL, ? the time of the verification or NULL, ? the
-- name or NULL.
SELECT u.id
FROM pqauth_users AS u
WHERE u.id = ?
    AND u.email IS ?
    AND u.email_verified_at IS ?
    AND u.name IS ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = u.id AND pr.deleted_at IS NULL
    )
