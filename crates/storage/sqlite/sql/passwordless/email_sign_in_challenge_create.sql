-- Writes the challenge of an email sign-in with the MAC of its code (PWL-1, CRY-7). The
-- batch of replace_email_sign_in runs it before email_sign_in_create.sql (STO-12).
-- Parameters: ? the identifier, ? the purpose, ? the user, ? the secret digest,
-- ? the code MAC, ? attempts, ? max_attempts, ? the time of creation, ? the expiry,
-- ? consumed_at.
INSERT INTO pqauth_challenges (
    id, purpose, user_id, secret_digest, code_mac, attempts, max_attempts,
    created_at, expires_at, consumed_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
