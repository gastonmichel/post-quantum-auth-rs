-- Finds the sign-up challenge of a passkey by its secret digest (PKY-13). The challenge has no
-- user. The row comes back also if it expired or a caller consumed it.
-- Parameters: $1 the secret digest.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in
FROM pqauth_challenges AS c
WHERE c.secret_digest = $1 AND c.purpose = 'passkey_sign_up' AND c.user_id IS NULL
