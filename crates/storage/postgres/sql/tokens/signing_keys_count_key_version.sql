-- Counts the sealed seeds with one key version, for auth keys status (CRY-3, PLT-3).
-- Parameters: $1 the root key version of the seal.
SELECT count(*) AS "seeds!" FROM pqauth_signing_keys WHERE sealed_key_version = $1
