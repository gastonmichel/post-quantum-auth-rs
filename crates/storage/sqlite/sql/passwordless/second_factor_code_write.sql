-- Writes the email code of a challenge, or replaces its earlier code (TFA-6, STO-12).
-- The batch of replace_sign_in_code and the batch of replace_step_up_code run it last.
-- Parameters: ? the challenge, ? the session of a step-up or null, ? the lowercase address,
-- ? the MAC of the code, ? its root key version, ? the expiry.
INSERT INTO pqauth_second_factor_codes (
    challenge_id, session_id, email_normalized, code_mac, code_key_version, expires_at
)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (challenge_id) DO UPDATE
SET email_normalized = excluded.email_normalized,
    code_mac = excluded.code_mac,
    code_key_version = excluded.code_key_version,
    expires_at = excluded.expires_at
