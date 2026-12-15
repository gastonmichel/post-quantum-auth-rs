-- The fixture of the race tests: locks the row of a signing key (TOK-2).
-- Parameters: $1 the kid.
SELECT 1 FROM pqauth_signing_keys WHERE kid = $1 FOR UPDATE
