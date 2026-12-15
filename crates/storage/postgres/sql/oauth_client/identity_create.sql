-- Writes the identity of a new user (OAC-5, OAC-8). The batch of create_user_with_identity
-- writes the user first, in the same transaction. A duplicate pair of provider and subject
-- aborts the batch, and no row stays (STO-3).
-- Parameters: $1 the identifier, $2 the user, $3 the provider, $4 the subject,
-- $5 the address, $6 email_verified, $7 the sealed access token, $8 the sealed refresh
-- token, $9 their key version, $10 the expiry of the access token, $11 created_at,
-- $12 updated_at.
INSERT INTO pqauth_identities (
    id, user_id, provider, subject, email, email_verified, access_token_sealed,
    refresh_token_sealed, sealed_key_version, access_expires_at, created_at, updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
