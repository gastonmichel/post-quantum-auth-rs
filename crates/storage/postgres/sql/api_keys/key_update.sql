-- Changes the given fields of an API key that is not expired (AKY-1, ARC-6). A different
-- expiry time clears the mark of the notice. A key of a deleted owner does not change
-- (STO-19).
-- Parameters: $1 the owner, $2 the key, $3 the time now, $4 the name or null to keep it,
-- $5 true to write the limit, $6 the limit or null, $7 true to write the expiry time,
-- $8 the expiry time or null.
UPDATE pqauth_api_keys AS k
SET
    name = coalesce($4::text, k.name),
    rate_limit = CASE WHEN $5::boolean THEN $6::bigint ELSE k.rate_limit END,
    expires_at = CASE WHEN $7::boolean THEN $8::timestamptz ELSE k.expires_at END,
    expiry_notice_at = CASE
        WHEN $7::boolean AND k.expires_at IS DISTINCT FROM $8::timestamptz THEN NULL
        ELSE k.expiry_notice_at
    END
FROM pqauth_principals AS pr
WHERE k.owner_id = $1 AND k.id = $2 AND (k.expires_at IS NULL OR k.expires_at > $3)
    AND pr.id = k.owner_id AND pr.deleted_at IS NULL
