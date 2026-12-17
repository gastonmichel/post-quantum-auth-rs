-- Finds an authorization request with its challenge, one row for each scope (OAP-7, STO-12,
-- STO-15). The row comes back also if it expired or a caller consumed it.
-- Parameters: $1 the challenge.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in,
    r.client_id, r.redirect_uri, r.resource_id, r.state, r.code_challenge, r.nonce, r.prompt,
    r.max_age, r.hint_subject, r.binding_digest, s.scope AS "scope?"
FROM pqauth_challenges AS c
JOIN pqauth_oauth_authorization_requests AS r ON r.challenge_id = c.id
LEFT JOIN pqauth_oauth_authorization_request_scopes AS s ON s.challenge_id = r.challenge_id
WHERE c.id = $1
ORDER BY s.scope COLLATE "C"
