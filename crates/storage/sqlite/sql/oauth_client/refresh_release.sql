-- Ends the claim of a refresh that failed (OAC-6). The statement changes the row only if
-- the stored refresh token is still the token of the refresh.
-- Parameters: ? the identity, ? the sealed refresh token.
UPDATE pqauth_identities
SET refresh_lease_until = NULL
WHERE id = ? AND refresh_token_sealed = ?
