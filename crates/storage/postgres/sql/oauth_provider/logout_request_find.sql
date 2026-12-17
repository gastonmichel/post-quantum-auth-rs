-- Finds a logout request with its challenge (OAP-14, STO-12). The row comes back also if it
-- expired or a caller consumed it.
-- Parameters: $1 the challenge.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in,
    r.has_hint, r.session_id, r.client_id, r.post_logout_redirect_uri, r.state, r.binding_digest
FROM pqauth_challenges AS c
JOIN pqauth_oauth_logout_requests AS r ON r.challenge_id = c.id
WHERE c.id = $1
