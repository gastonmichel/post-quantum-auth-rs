-- Finds the email code of a step-up by its session, with its challenge, in one statement with
-- joins (TFA-6, SES-5, STO-15). It also gives a code that a caller consumed and a code that
-- expired. No row if the user is deleted (STO-19, STO-20).
-- Parameters: $1 the session.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts, c.created_at,
    c.expires_at, c.consumed_at, c.denied_after_sign_in, f.email_normalized, f.code_mac,
    f.code_key_version, f.expires_at AS code_expires_at
FROM pqauth_second_factor_codes AS f
JOIN pqauth_challenges AS c ON c.id = f.challenge_id
JOIN pqauth_principals AS pr ON pr.id = c.user_id
WHERE f.session_id = $1
    AND pr.deleted_at IS NULL
