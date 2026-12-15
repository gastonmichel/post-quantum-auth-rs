-- Writes a challenge and its pending sign-in row in one statement (STO-12).
-- A constraint violation aborts the statement, and no row stays (STO-3).
-- Parameters: $1 to $9 as in challenge_create.sql, $10 the first method,
-- $11 its strength, $12 its time, $13 persistent, $14 the known device, $15 the binding digest,
-- $16 the factor kinds (TFA-1), $17 the identity at the provider (SES-12).
WITH challenge AS (
    INSERT INTO pqauth_challenges (
        id, purpose, user_id, secret_digest, attempts, max_attempts,
        created_at, expires_at, consumed_at
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
    RETURNING id
)
INSERT INTO pqauth_pending_sign_ins (
    challenge_id, first_method, first_strength, first_at, persistent,
    known_device_id, binding_digest, factors, identity_id
)
SELECT challenge.id, $10, $11, $12, $13, $14, $15, $16, $17
FROM challenge
