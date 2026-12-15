-- Finds the email code of a sign-in by the identifier of its challenge (TFA-6, STO-15). A code
-- of a step-up gives no row. No row if the user is deleted (STO-19, STO-20).
-- Parameters: $1 the challenge.
SELECT f.email_normalized, f.code_mac, f.code_key_version, f.expires_at
FROM pqauth_second_factor_codes AS f
JOIN pqauth_challenges AS c ON c.id = f.challenge_id
JOIN pqauth_principals AS pr ON pr.id = c.user_id
WHERE f.challenge_id = $1
    AND f.session_id IS NULL
    AND pr.deleted_at IS NULL
