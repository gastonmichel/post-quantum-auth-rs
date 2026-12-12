-- Writes a challenge and its pending sign-up row as the newest sign-up of the address, in
-- one statement (CRD-4, STO-12). The batch of replace_pending_sign_up runs it last. If a
-- concurrent batch wrote the newest row of the address first, the unique constraint of
-- newest_for aborts the batch, and no row stays (STO-3).
-- Parameters: $1 the identifier, $2 the purpose, $3 the secret digest, $4 attempts,
-- $5 max_attempts, $6 the time of creation, $7 the expiry, $8 consumed_at, $9 the address,
-- $10 its lowercase form, $11 the name, $12 the invitation digest, $13 the binding digest.
WITH challenge AS (
    INSERT INTO pqauth_challenges (
        id, purpose, user_id, secret_digest, attempts, max_attempts,
        created_at, expires_at, consumed_at
    )
    VALUES ($1, $2, NULL, $3, $4, $5, $6, $7, $8)
    RETURNING id
)
INSERT INTO pqauth_pending_sign_ups (
    challenge_id, email, email_normalized, name, invitation_digest, binding_digest, newest_for
)
SELECT challenge.id, $9, $10, $11, $12, $13, $10
FROM challenge
