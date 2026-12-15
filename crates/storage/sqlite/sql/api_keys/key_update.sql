-- Changes the given fields of an API key that is not expired (AKY-1, ARC-6). A different
-- expiry time clears the mark of the notice. A key of a deleted owner does not change
-- (STO-19).
-- Parameters: ? the name or null to keep it, ? 1 to write the limit, ? the limit or null,
-- ? 1 to write the expiry time, ? the expiry time or null, ? 1 to write the expiry time,
-- ? the expiry time or null, ? the owner, ? the key, ? the time now.
UPDATE pqauth_api_keys
SET
    name = coalesce(?, name),
    rate_limit = CASE WHEN ? THEN ? ELSE rate_limit END,
    expires_at = CASE WHEN ? THEN ? ELSE expires_at END,
    expiry_notice_at = CASE WHEN ? AND expires_at IS NOT ? THEN NULL ELSE expiry_notice_at END
WHERE owner_id = ? AND id = ? AND (expires_at IS NULL OR expires_at > ?)
    AND owner_id IN (SELECT id FROM pqauth_principals WHERE deleted_at IS NULL)
