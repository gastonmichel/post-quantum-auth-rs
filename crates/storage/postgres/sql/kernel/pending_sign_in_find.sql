-- Finds a challenge and its pending sign-in row, with one join (STO-12, STO-15).
-- The row comes back also if it expired or a caller consumed it.
-- A challenge of a deleted user gives no row (STO-19, STO-20).
-- Parameters: $1 the identifier of the challenge.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in,
    p.first_method, p.first_strength, p.first_at, p.persistent,
    p.known_device_id, p.binding_digest, p.factors, p.identity_id
FROM pqauth_challenges AS c
JOIN pqauth_pending_sign_ins AS p ON p.challenge_id = c.id
WHERE c.id = $1
    AND (
        c.user_id IS NULL
        OR EXISTS (
            SELECT 1 FROM pqauth_principals AS pr
            WHERE pr.id = c.user_id AND pr.deleted_at IS NULL
        )
    )
