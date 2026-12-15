-- Writes an API key if its owner has fewer keys than the maximum (AKY-1). An expired key that
-- is still in the table counts. The transaction has the write lock of the database.
-- Parameters: ? the key, ? the owner, ? the creator or null, ? the name, ? the display prefix,
-- ? the digest, ? the limit or null, ? the expiry time or null, ? the time of creation,
-- ? the owner, ? the maximum count of keys.
INSERT INTO pqauth_api_keys (
    id, owner_id, created_by, name, display_prefix, key_digest, rate_limit, expires_at,
    created_at
)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT count(*) FROM pqauth_api_keys WHERE owner_id = ?) < ?
