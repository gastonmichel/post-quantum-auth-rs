-- Writes the email code of a challenge, or replaces its earlier code (TFA-6, STO-12).
-- The batch of replace_sign_in_code and the batch of replace_step_up_code run it last.
-- Parameters: $1 the challenge, $2 the session of a step-up or null, $3 the lowercase
-- address, $4 the MAC of the code, $5 its root key version, $6 the expiry.
INSERT INTO pqauth_second_factor_codes (
    challenge_id, session_id, email_normalized, code_mac, code_key_version, expires_at
)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (challenge_id) DO UPDATE
SET email_normalized = excluded.email_normalized,
    code_mac = excluded.code_mac,
    code_key_version = excluded.code_key_version,
    expires_at = excluded.expires_at
