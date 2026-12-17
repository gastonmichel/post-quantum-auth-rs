-- Finds a user that is not deleted and has an address that is not verified (CRD-4, STO-19,
-- STO-20). The batch of renew_verification_link runs it after the lock of the user row. Thus
-- it reads the write of a concurrent verification or of a concurrent change (STO-3).
-- Parameters: $1 the user, $2 the address, as the user typed it.
SELECT u.id
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = $1
    AND u.email = $2
    AND u.email_verified_at IS NULL
    AND pr.deleted_at IS NULL
