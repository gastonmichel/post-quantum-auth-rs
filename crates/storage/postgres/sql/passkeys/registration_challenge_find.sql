-- Finds the registration challenge of a passkey by its secret digest (PKY-9). A challenge of a
-- deleted user gives no row (STO-19, STO-20). The row comes back also if it expired or a
-- caller consumed it.
-- Parameters: $1 the secret digest.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in
FROM pqauth_challenges AS c
JOIN pqauth_principals AS pr ON pr.id = c.user_id
WHERE c.secret_digest = $1 AND c.purpose = 'passkey_registration' AND pr.deleted_at IS NULL
