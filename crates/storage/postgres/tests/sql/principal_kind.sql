-- The fixture of the conformance suite: reads the kind of a principal (STO-20).
-- Parameters: $1 the identifier of the principal.
SELECT kind FROM pqauth_principals WHERE id = $1
