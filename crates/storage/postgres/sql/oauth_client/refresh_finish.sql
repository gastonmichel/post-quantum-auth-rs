-- Writes the tokens of a refresh and ends its claim (OAC-6). The statement changes the row
-- only if the stored refresh token is still the token of the refresh. Thus the tokens of a
-- later sign-in stay.
-- Parameters: $1 the identity, $2 the sealed refresh token of the refresh, $3 the new
-- sealed access token, $4 the new sealed refresh token, $5 their key version, $6 the expiry
-- of the access token, $7 updated_at.
UPDATE pqauth_identities
SET access_token_sealed = $3, refresh_token_sealed = $4, sealed_key_version = $5,
    access_expires_at = $6, updated_at = $7, refresh_lease_until = NULL
WHERE id = $1 AND refresh_token_sealed = $2
