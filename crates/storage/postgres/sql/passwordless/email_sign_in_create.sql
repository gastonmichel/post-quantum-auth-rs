-- Writes a challenge with the MAC of its code and its email sign-in row as the newest
-- sign-in of the address, in one statement (PWL-1, CRY-7, STO-12). The batch of
-- replace_email_sign_in runs it last. If a concurrent batch wrote the newest row of the
-- address first, the unique constraint of newest_for aborts the batch, and no row stays
-- (STO-3).
-- Parameters: $1 the identifier, $2 the purpose, $3 the user, $4 the secret digest,
-- $5 the code MAC, $6 attempts, $7 max_attempts, $8 the time of creation, $9 the expiry,
-- $10 consumed_at, $11 the address, $12 its lowercase form, $13 the name, $14 persistent,
-- $15 the binding digest, $16 the root key version of the code MAC.
WITH challenge AS (
    INSERT INTO pqauth_challenges (
        id, purpose, user_id, secret_digest, code_mac, attempts, max_attempts,
        created_at, expires_at, consumed_at
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
    RETURNING id
)
INSERT INTO pqauth_pending_email_sign_ins (
    challenge_id, email, email_normalized, name, persistent, binding_digest,
    code_key_version, newest_for
)
SELECT challenge.id, $11, $12, $13, $14, $15, $16, $12
FROM challenge
