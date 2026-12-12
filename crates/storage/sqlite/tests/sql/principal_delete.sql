-- The fixture of the conformance suite: deletes a principal row, as the purge does (STO-19, STO-20).
-- Parameters: ? the identifier of the principal.
DELETE FROM pqauth_principals WHERE id = ?
