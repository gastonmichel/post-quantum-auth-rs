-- Locks the sign-in challenge of a new email code, only if it is open and if its user still has
-- the verified address (TFA-6, STO-19, STO-20). The batch of replace_sign_in_code runs it
-- first. The locks of the principal and of the user row come before the lock of the challenge
-- (STO-3). Thus a change of the address and this batch run one after the other.
-- Parameters: $1 the challenge, $2 the user, $3 the time now, $4 the lowercase address.
SELECT c.id
FROM pqauth_principals AS pr
JOIN pqauth_users AS u ON u.id = pr.id
JOIN pqauth_challenges AS c ON c.user_id = u.id
WHERE pr.id = $2
    AND pr.deleted_at IS NULL
    AND u.email_normalized = $4
    AND u.email_verified_at IS NOT NULL
    AND c.id = $1
    AND c.purpose = 'sign_in_pending'
    AND c.consumed_at IS NULL
    AND c.expires_at > $3
FOR SHARE OF pr, u FOR NO KEY UPDATE OF c
