-- Claims the refresh of the tokens of an identity (OAC-6). The claim succeeds only if the
-- stored refresh token is the token that the caller read, and no different claim is valid.
-- Parameters: $1 the identity, $2 the sealed refresh token, $3 the time now, $4 the end of
-- the claim.
UPDATE pqauth_identities
SET refresh_lease_until = $4
WHERE id = $1 AND refresh_token_sealed = $2
    AND (refresh_lease_until IS NULL OR refresh_lease_until <= $3)
