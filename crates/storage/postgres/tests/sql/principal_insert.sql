-- The fixture of the conformance suite: writes a principal row only (STO-20).
-- Parameters: $1 the identifier, $2 the kind, $3 the time of creation.
INSERT INTO pqauth_principals (id, kind, created_at) VALUES ($1, $2, $3)
