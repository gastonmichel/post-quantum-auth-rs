-- Writes the mark of the expiry notice for one expiry time (AKY-1, ARC-6). Only one caller
-- changes the row. A key of a deleted owner does not change (STO-19).
-- Parameters: $1 the key, $2 the expiry time, $3 the time now.
UPDATE pqauth_api_keys AS k
SET expiry_notice_at = $3
FROM pqauth_principals AS pr
WHERE k.id = $1 AND k.expires_at = $2 AND k.expiry_notice_at IS NULL
    AND pr.id = k.owner_id AND pr.deleted_at IS NULL
