-- The fixture of the race tests: locks the user row (CRD-5, CRD-6). A challenge insert of
-- the user then waits at the check of its foreign key.
-- Parameters: $1 the identifier of the user.
SELECT id FROM pqauth_users WHERE id = $1 FOR UPDATE
