-- Writes the identity of a new user (OAC-5, OAC-8). The batch of create_user_with_identity
-- writes the user first, in the same transaction. A duplicate pair of provider and subject
-- aborts the batch, and no row stays (STO-3).
-- Parameters: ? the identifier, ? the user, ? the provider, ? the subject,
-- ? the address, ? email_verified, ? the sealed access token, ? the sealed refresh token,
-- ? their key version, ? the expiry of the access token, ? created_at, ? updated_at.
INSERT INTO pqauth_identities (
    id, user_id, provider, subject, email, email_verified, access_token_sealed,
    refresh_token_sealed, sealed_key_version, access_expires_at, created_at, updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
