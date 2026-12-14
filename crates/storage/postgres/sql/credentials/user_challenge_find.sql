-- Finds the challenge of a user by its secret digest and its purpose (CRD-4, CRD-5). The
-- flows of this statement have no flow row (STO-12). A challenge with no user, or of a
-- deleted user, gives no row (STO-19, STO-20). The row comes back also if it expired or a
-- caller consumed it.
-- Parameters: $1 the secret digest, $2 the purpose.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in
FROM pqauth_challenges AS c
JOIN pqauth_principals AS pr ON pr.id = c.user_id
WHERE c.secret_digest = $1 AND c.purpose = $2 AND pr.deleted_at IS NULL
