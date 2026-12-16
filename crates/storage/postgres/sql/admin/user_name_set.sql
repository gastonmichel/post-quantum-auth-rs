-- Writes or removes the name of a user who is not deleted (ADM-1, STO-19, STO-20).
-- Parameters: $1 the user, $2 the name or null, $3 the time of the change.
UPDATE pqauth_users
SET name = $2, updated_at = $3
WHERE id = $1
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_users.id AND pr.deleted_at IS NULL
    )
