-- Finds the challenge with a secret digest and its flow row, with one join (OAC-1,
-- STO-12, STO-15). The row comes back also if it expired or a caller consumed it.
-- Parameters: $1 the digest of the state.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in,
    s.provider, s.verifier_sealed, s.binding_digest, s.redirect_to, s.error_redirect_to,
    s.user_id AS link_user_id, s.session_id AS link_session_id
FROM pqauth_challenges AS c
JOIN pqauth_oauth_states AS s ON s.challenge_id = c.id
WHERE c.secret_digest = $1
