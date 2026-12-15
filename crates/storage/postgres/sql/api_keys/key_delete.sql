-- Deletes an API key of one owner (AKY-1). The cascade deletes its scopes (STO-14). A key of
-- a deleted owner stays (STO-19).
-- Parameters: $1 the owner, $2 the key.
DELETE FROM pqauth_api_keys AS k
USING pqauth_principals AS pr
WHERE k.owner_id = $1 AND k.id = $2 AND pr.id = k.owner_id AND pr.deleted_at IS NULL
