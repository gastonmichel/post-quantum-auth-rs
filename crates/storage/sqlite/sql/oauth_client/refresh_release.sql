-- Ends the claim of a refresh that failed (OAC-6). The statement changes the row only if
-- the stored refresh token is still the token of the refresh, and the stored claim is the
-- claim of the caller. Thus a late caller does not end the claim of a different caller.
-- Parameters: ? the identity, ? the sealed refresh token, ? the end of the claim of the
-- caller.
UPDATE pqauth_identities
SET refresh_lease_until = NULL
WHERE id = ? AND refresh_token_sealed = ? AND refresh_lease_until = ?
