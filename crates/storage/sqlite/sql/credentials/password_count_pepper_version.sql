-- Counts the password rows with one pepper version, for auth keys status (CRY-3, CRY-9).
-- A row with no pepper version is not counted.
-- Parameters: ? the root key version of the pepper.
SELECT count(*) AS "passwords!: i64" FROM pqauth_passwords WHERE pepper_version = ?
