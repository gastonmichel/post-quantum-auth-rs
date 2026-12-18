-- Gives a row if the principal exists and is not deleted (AKY-1, STO-19). It is the first guard
-- of create_api_key.
-- Parameters: ? the principal.
SELECT id FROM pqauth_principals WHERE id = ? AND deleted_at IS NULL
