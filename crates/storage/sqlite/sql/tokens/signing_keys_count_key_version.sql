-- Counts the sealed seeds with one key version, for auth keys status (CRY-3, PLT-3).
-- Parameters: ? the root key version of the seal.
SELECT count(*) AS "seeds!: i64" FROM pqauth_signing_keys WHERE sealed_key_version = ?
