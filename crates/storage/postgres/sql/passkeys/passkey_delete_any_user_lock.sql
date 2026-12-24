-- Locks the principal of a user that is not deleted (PKY-14, STO-19, STO-20). The batch of
-- delete_passkey_if_any_other runs it first. Thus two deletions for one user run one after the
-- other, and the second one sees the result of the first one. A user that a deletion removed
-- gives no row.
-- Parameters: $1 the user.
SELECT 1 AS "user!"
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = $1 AND pr.deleted_at IS NULL
FOR NO KEY UPDATE OF pr
