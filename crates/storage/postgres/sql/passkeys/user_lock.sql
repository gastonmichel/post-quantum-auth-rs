-- Locks the principal of a user that is not deleted (PKY-4, STO-19, STO-20). The batch of
-- create_passkey runs it first. Thus two creations for one user run one after the other, and
-- the second one counts the passkey of the first one. A deletion of the user waits for the
-- batch, and a user that a deletion removed gives no row.
-- Parameters: $1 the user.
SELECT 1 AS "user!"
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = $1 AND pr.deleted_at IS NULL
FOR NO KEY UPDATE OF pr
