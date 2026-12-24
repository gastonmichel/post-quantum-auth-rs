-- Finds the passkey challenge of a second factor or of a step-up by its secret digest (PKY-12).
-- A challenge of a deleted user gives no row (STO-19, STO-20). The row comes back also if it
-- expired or a caller consumed it.
-- Parameters: $1 the secret digest.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in
FROM pqauth_challenges AS c
JOIN pqauth_principals AS pr ON pr.id = c.user_id
WHERE c.secret_digest = $1
    AND c.purpose IN ('passkey_second_factor', 'passkey_step_up')
    AND pr.deleted_at IS NULL
