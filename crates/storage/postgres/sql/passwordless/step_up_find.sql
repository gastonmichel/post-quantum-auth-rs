-- Finds the challenge of a step-up link by the digest of its token, with its session, in one
-- statement with joins (SES-5, STO-15). It also gives a link that a caller consumed and a
-- link that expired. Thus the feature can give the correct error. No row if the user is
-- deleted (STO-19, STO-20).
-- Parameters: $1 the secret digest.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts, c.created_at,
    c.expires_at, c.consumed_at, c.denied_after_sign_in, p.session_id
FROM pqauth_challenges AS c
JOIN pqauth_pending_step_ups AS p ON p.challenge_id = c.id
JOIN pqauth_principals AS pr ON pr.id = c.user_id
WHERE c.secret_digest = $1
    AND pr.deleted_at IS NULL
