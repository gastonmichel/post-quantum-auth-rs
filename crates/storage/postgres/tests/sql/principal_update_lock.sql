-- The fixture of the race tests: locks the principal row as a deletion does (STO-19). A
-- batch that locks the principal with FOR SHARE then waits.
-- Parameters: $1 the identifier of the principal.
SELECT id FROM pqauth_principals WHERE id = $1 FOR UPDATE
