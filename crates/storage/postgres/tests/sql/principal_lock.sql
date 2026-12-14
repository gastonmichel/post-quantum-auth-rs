-- The fixture of the race tests: locks the principal row as a session write does (STO-19).
-- Parameters: $1 the identifier of the principal.
SELECT id FROM pqauth_principals WHERE id = $1 FOR SHARE
