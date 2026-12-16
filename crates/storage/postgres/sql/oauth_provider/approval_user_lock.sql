-- Locks the user of an approval or of a removed consent, only if the user is not deleted (OAP-7,
-- STO-3, STO-19, STO-20). It is the first statement of the batch. The lock of the user row puts
-- the batches of the consents of one user in a sequence. A deletion of the user waits for this
-- batch. If the deletion came first, this statement waits, and then it gives no row.
-- Parameters: $1 the user.
SELECT u.id
FROM pqauth_principals AS pr
JOIN pqauth_users AS u ON u.id = pr.id
WHERE pr.id = $1 AND pr.deleted_at IS NULL
FOR SHARE OF pr FOR NO KEY UPDATE OF u
