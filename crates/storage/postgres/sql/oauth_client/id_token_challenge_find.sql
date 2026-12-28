-- Finds the nonce challenge of a sign-in with an ID token by its secret digest (OAC-14). The
-- challenge has no user. The row comes back also if it expired or a caller consumed it.
-- Parameters: $1 the secret digest.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in
FROM pqauth_challenges AS c
WHERE c.secret_digest = $1 AND c.purpose = 'id_token_sign_in' AND c.user_id IS NULL
