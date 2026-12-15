-- Finds the sign-in challenge of a new email code, only if it is open and if its user still has
-- the verified address (TFA-6, STO-19, STO-20). The batch of replace_sign_in_code runs it
-- first. The transaction holds the write lock from its start. Thus no change of the address
-- comes between this read and the write.
-- Parameters: ? the challenge, ? the user, ? the lowercase address, ? the time now.
SELECT c.id
FROM pqauth_challenges AS c
JOIN pqauth_users AS u ON u.id = c.user_id
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE c.id = ?
    AND c.user_id = ?
    AND pr.deleted_at IS NULL
    AND u.email_normalized = ?
    AND u.email_verified_at IS NOT NULL
    AND c.purpose = 'sign_in_pending'
    AND c.consumed_at IS NULL
    AND c.expires_at > ?
