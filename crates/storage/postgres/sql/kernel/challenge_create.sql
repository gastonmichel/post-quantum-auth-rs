-- Writes a challenge with no flow row (ARC-6).
-- Parameters: $1 the identifier, $2 the purpose, $3 the user, $4 the secret digest,
-- $5 attempts, $6 max_attempts, $7 the time of creation, $8 the expiry, $9 consumed_at.
INSERT INTO pqauth_challenges (
    id, purpose, user_id, secret_digest, attempts, max_attempts,
    created_at, expires_at, consumed_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
