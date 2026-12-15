-- Finds a user who is not deleted (ORG-4, STO-19). The batch of create_organization runs it
-- first.
-- Parameters: ? the user.
SELECT id FROM pqauth_principals WHERE id = ? AND kind = 'user' AND deleted_at IS NULL
