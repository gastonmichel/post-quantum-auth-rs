-- Writes the tokens of a refresh and ends its claim (OAC-6). The statement changes the row
-- only if the stored refresh token is still the token of the refresh. Thus the tokens of a
-- later sign-in stay.
-- Parameters: ? the new sealed access token, ? the new sealed refresh token, ? their key
-- version, ? the expiry of the access token, ? updated_at, ? the identity, ? the sealed
-- refresh token of the refresh.
UPDATE pqauth_identities
SET access_token_sealed = ?, refresh_token_sealed = ?, sealed_key_version = ?,
    access_expires_at = ?, updated_at = ?, refresh_lease_until = NULL
WHERE id = ? AND refresh_token_sealed = ?
