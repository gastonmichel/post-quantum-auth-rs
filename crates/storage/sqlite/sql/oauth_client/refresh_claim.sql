-- Claims the refresh of the tokens of an identity (OAC-6). The claim succeeds only if the
-- stored refresh token is the token that the caller read, and no different claim is valid.
-- Parameters: ? the end of the claim, ? the identity, ? the sealed refresh token,
-- ? the time now.
UPDATE pqauth_identities
SET refresh_lease_until = ?
WHERE id = ? AND refresh_token_sealed = ?
    AND (refresh_lease_until IS NULL OR refresh_lease_until <= ?)
