-- Ends the claim of a refresh that failed (OAC-6). The statement changes the row only if
-- the stored refresh token is still the token of the refresh.
-- Parameters: $1 the identity, $2 the sealed refresh token.
UPDATE pqauth_identities
SET refresh_lease_until = NULL
WHERE id = $1 AND refresh_token_sealed = $2
