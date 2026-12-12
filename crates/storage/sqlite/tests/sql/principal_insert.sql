-- The fixture of the conformance suite: writes a principal row only (STO-20).
-- Parameters: ? the identifier, ? the kind, ? the time of creation.
INSERT INTO pqauth_principals (id, kind, created_at) VALUES (?, ?, ?)
