-- Writes the mark of the expiry notice for one expiry time (AKY-1, ARC-6). Only one caller
-- changes the row. A key of a deleted owner does not change (STO-19).
-- Parameters: ? the time now, ? the key, ? the expiry time.
UPDATE pqauth_api_keys
SET expiry_notice_at = ?
WHERE id = ? AND expires_at = ? AND expiry_notice_at IS NULL
    AND owner_id IN (SELECT id FROM pqauth_principals WHERE deleted_at IS NULL)
