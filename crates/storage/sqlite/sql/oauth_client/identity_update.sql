-- Writes the address and the sealed tokens of a sign-in on its identity (OAC-6). It also
-- ends the claim of a refresh. The statement changes no identity of a deleted user
-- (STO-19, STO-20).
-- Parameters: ? the address, ? email_verified, ? the sealed access token, ? the sealed
-- refresh token, ? their key version, ? the expiry of the access token, ? updated_at,
-- ? the identity.
UPDATE pqauth_identities
SET email = ?, email_verified = ?, access_token_sealed = ?, refresh_token_sealed = ?,
    sealed_key_version = ?, access_expires_at = ?, updated_at = ?,
    refresh_lease_until = NULL
WHERE id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_identities.user_id AND pr.deleted_at IS NULL
    )
