-- Finds a user who is not deleted (ORG-4, STO-19). It is the first guard of the list of
-- create_organization (STO-3).
-- Parameters: ? the user.
SELECT id FROM pqauth_principals WHERE id = ? AND kind = 'user' AND deleted_at IS NULL
