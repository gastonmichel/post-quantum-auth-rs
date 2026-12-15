-- Writes the identity of an implicit link, only if the user has the address, the address is
-- verified, and the user is not deleted (OAC-5, STO-19, STO-20). A duplicate pair of
-- provider and subject is a constraint error.
-- Parameters: ? the identifier, ? the user, ? the provider, ? the subject,
-- ? the address, ? email_verified, ? the sealed access token, ? the sealed refresh token,
-- ? their key version, ? the expiry of the access token, ? created_at, ? updated_at,
-- ? the user, ? the lowercase form of the address.
INSERT INTO pqauth_identities (
    id, user_id, provider, subject, email, email_verified, access_token_sealed,
    refresh_token_sealed, sealed_key_version, access_expires_at, created_at, updated_at
)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE EXISTS (
    SELECT 1
    FROM pqauth_users AS u
    JOIN pqauth_principals AS pr ON pr.id = u.id
    WHERE u.id = ? AND u.email_normalized = ? AND u.email_verified_at IS NOT NULL
        AND pr.deleted_at IS NULL
)
