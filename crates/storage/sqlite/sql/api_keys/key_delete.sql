-- Deletes an API key of one owner (AKY-1). The cascade deletes its scopes (STO-14). A key of
-- a deleted owner stays (STO-19).
-- Parameters: ? the owner, ? the key.
DELETE FROM pqauth_api_keys
WHERE owner_id = ? AND id = ?
    AND owner_id IN (SELECT id FROM pqauth_principals WHERE deleted_at IS NULL)
