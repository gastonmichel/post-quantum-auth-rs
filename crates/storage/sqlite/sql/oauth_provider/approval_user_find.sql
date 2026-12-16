-- Finds a user that is not deleted, at the start of the batch of a removed consent (OAP-7,
-- STO-19).
-- Parameters: ? the user.
SELECT u.id
FROM pqauth_principals AS pr
JOIN pqauth_users AS u ON u.id = pr.id
WHERE pr.id = ? AND pr.deleted_at IS NULL
