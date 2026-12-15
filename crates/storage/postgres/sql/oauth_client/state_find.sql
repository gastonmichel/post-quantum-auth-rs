-- Finds the challenge with a secret digest and its flow row, one row for each scope of the
-- request, with joins (OAC-1, STO-12, STO-15). A flow with no scope gives one row with a null
-- scope. The row comes back also if it expired or a caller consumed it.
-- Parameters: $1 the digest of the state.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in,
    s.provider, s.verifier_sealed, s.binding_digest, s.redirect_to, s.error_redirect_to,
    s.user_id AS link_user_id, s.session_id AS link_session_id, o.scope AS "scope?"
FROM pqauth_challenges AS c
JOIN pqauth_oauth_states AS s ON s.challenge_id = c.id
LEFT JOIN pqauth_oauth_state_scopes AS o ON o.challenge_id = s.challenge_id
WHERE c.secret_digest = $1
ORDER BY o.scope COLLATE "C"
