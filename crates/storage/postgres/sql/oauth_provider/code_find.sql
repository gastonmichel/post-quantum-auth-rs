-- Finds an authorization code with its challenge, one row for each scope (OAP-7, STO-12,
-- STO-15). The row comes back also if it expired or a caller consumed it. A code of a deleted
-- user gives no row (STO-19).
-- Parameters: $1 the digest of the code.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in,
    o.client_id, o.session_id, o.redirect_uri, o.resource_id, o.code_challenge, o.nonce,
    o.authenticated_at, s.scope AS "scope?"
FROM pqauth_challenges AS c
JOIN pqauth_principals AS pr ON pr.id = c.user_id AND pr.deleted_at IS NULL
JOIN pqauth_oauth_authorization_codes AS o ON o.challenge_id = c.id
LEFT JOIN pqauth_oauth_authorization_code_scopes AS s ON s.challenge_id = o.challenge_id
WHERE c.secret_digest = $1
ORDER BY s.scope COLLATE "C"
