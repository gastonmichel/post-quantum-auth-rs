-- Writes the address and the sealed tokens of a sign-in on its identity (OAC-6). It also
-- ends the claim of a refresh. The statement changes no identity of a deleted user. It
-- locks the principal row with FOR SHARE. Thus a delete of the user that waits for this
-- batch then erases these tokens (STO-19, STO-20).
-- Parameters: $1 the identity, $2 the address, $3 email_verified, $4 the sealed access
-- token, $5 the sealed refresh token, $6 their key version, $7 the expiry of the access
-- token, $8 updated_at.
WITH owner AS (
    SELECT pr.id
    FROM pqauth_principals AS pr
    JOIN pqauth_identities AS found ON found.user_id = pr.id
    WHERE found.id = $1 AND pr.deleted_at IS NULL
    FOR SHARE OF pr
)
UPDATE pqauth_identities AS i
SET email = $2, email_verified = $3, access_token_sealed = $4, refresh_token_sealed = $5,
    sealed_key_version = $6, access_expires_at = $7, updated_at = $8,
    refresh_lease_until = NULL
FROM owner
WHERE i.id = $1 AND i.user_id = owner.id
