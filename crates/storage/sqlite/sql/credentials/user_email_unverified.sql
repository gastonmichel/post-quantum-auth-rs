-- Finds a user that is not deleted and has an address that is not verified (CRD-4, STO-19,
-- STO-20). The batch of renew_verification_link runs it first, with the write lock (STO-3).
-- Parameters: ? the user, ? the address, as the user typed it.
SELECT u.id
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = ?
    AND u.email = ?
    AND u.email_verified_at IS NULL
    AND pr.deleted_at IS NULL
