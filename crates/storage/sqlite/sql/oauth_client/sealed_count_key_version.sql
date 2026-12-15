-- Counts the identities and the flow rows with a value sealed under a root key version
-- (CRY-3, OAC-6).
-- Parameters: ? the root key version, ? the same version.
SELECT
    (SELECT count(*) FROM pqauth_identities WHERE sealed_key_version = ?)
    + (SELECT count(*) FROM pqauth_oauth_states WHERE sealed_key_version = ?) AS "rows!: i64"
