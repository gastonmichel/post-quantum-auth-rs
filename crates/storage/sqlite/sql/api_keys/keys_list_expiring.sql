-- Lists the API keys that must get the expiry notice, after an identifier (AKY-1, STO-9). A
-- key with a life that is not longer than the interval gets no notice. A key of a deleted
-- owner does not come back (STO-19).
-- Parameters: ? the time now, ? the end of the interval, ? the length of the interval,
-- ? the last identifier of the batch before or the empty text, ? the maximum count of rows.
SELECT
    k.id, k.owner_id, pr.kind, k.created_by, k.name, k.display_prefix,
    k.expires_at AS "expires_at!"
FROM pqauth_api_keys AS k
JOIN pqauth_principals AS pr ON pr.id = k.owner_id
WHERE k.expiry_notice_at IS NULL
    AND k.expires_at > ? AND k.expires_at <= ?
    AND k.expires_at - k.created_at > ?
    AND k.id > ?
    AND pr.deleted_at IS NULL
ORDER BY k.id
LIMIT ?
