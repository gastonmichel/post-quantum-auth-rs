-- Finds the challenge with a secret digest and its email sign-in row, with one join
-- (PWL-1, STO-12, STO-15). The row comes back also if it expired or a caller consumed it.
-- A challenge of a deleted user does not come back (STO-19, STO-20).
-- Parameters: $1 the secret digest.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.code_mac, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in,
    s.email, s.name, s.persistent, s.binding_digest, s.code_key_version
FROM pqauth_challenges AS c
JOIN pqauth_pending_email_sign_ins AS s ON s.challenge_id = c.id
WHERE c.secret_digest = $1
    AND (
        c.user_id IS NULL
        OR EXISTS (
            SELECT 1 FROM pqauth_principals AS pr
            WHERE pr.id = c.user_id AND pr.deleted_at IS NULL
        )
    )
