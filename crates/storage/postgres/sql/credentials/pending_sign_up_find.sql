-- Finds the challenge with a secret digest and its pending sign-up row, with one join
-- (STO-12, STO-15). The row comes back also if it expired or a caller consumed it.
-- Parameters: $1 the secret digest.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in,
    s.email, s.name, s.invitation_digest, s.binding_digest
FROM pqauth_challenges AS c
JOIN pqauth_pending_sign_ups AS s ON s.challenge_id = c.id
WHERE c.secret_digest = $1
