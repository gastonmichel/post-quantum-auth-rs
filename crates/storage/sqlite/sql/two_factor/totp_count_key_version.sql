-- Counts the TOTP rows with one key version, for auth keys status (CRY-3, PLT-3).
-- Each row counts: pending or active, and also the row of a deleted user until the purge.
-- Parameters: ? the root key version of the seal.
SELECT count(*) AS "totp!: i64" FROM pqauth_totp WHERE sealed_key_version = ?
