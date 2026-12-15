-- Writes an API key if its owner has fewer keys than the maximum (AKY-1). An expired key that
-- is still in the table counts. The batch of create_api_key locks the owner first.
-- Parameters: $1 the key, $2 the owner, $3 the creator or null, $4 the name, $5 the display
-- prefix, $6 the digest, $7 the limit or null, $8 the expiry time or null, $9 the time of
-- creation, $10 the maximum count of keys.
INSERT INTO pqauth_api_keys (
    id, owner_id, created_by, name, display_prefix, key_digest, rate_limit, expires_at,
    created_at
)
SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9
WHERE (SELECT count(*) FROM pqauth_api_keys WHERE owner_id = $2) < $10::bigint
