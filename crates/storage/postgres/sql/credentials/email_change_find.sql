-- Finds the challenge with a secret digest and the pending email change that holds it, with
-- one join (CRD-6, STO-12, STO-15). A change of a deleted user gives no row (STO-19). The
-- row comes back also if it expired or a caller consumed it.
-- Parameters: $1 the secret digest.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in,
    p.user_id AS pending_user_id, p.email, p.verify_challenge_id, p.approve_challenge_id,
    p.session_id
FROM pqauth_challenges AS c
JOIN pqauth_pending_email_changes AS p
    ON p.verify_challenge_id = c.id OR p.approve_challenge_id = c.id
JOIN pqauth_principals AS pr ON pr.id = p.user_id
WHERE c.secret_digest = $1 AND pr.deleted_at IS NULL
