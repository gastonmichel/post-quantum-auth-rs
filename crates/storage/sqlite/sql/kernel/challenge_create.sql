-- Writes a challenge with no flow row (ARC-6). The batch of create_pending_sign_in
-- also uses this statement, before pending_sign_in_create.sql (STO-12).
-- Parameters: ? the identifier, ? the purpose, ? the user, ? the secret digest,
-- ? attempts, ? max_attempts, ? the time of creation, ? the expiry, ? consumed_at.
INSERT INTO pqauth_challenges (
    id, purpose, user_id, secret_digest, attempts, max_attempts,
    created_at, expires_at, consumed_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
