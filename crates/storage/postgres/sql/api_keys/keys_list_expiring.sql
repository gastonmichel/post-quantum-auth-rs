-- Lists the API keys that must get the expiry notice, after an identifier (AKY-1, STO-9). A
-- key with a life that is not longer than the interval gets no notice. A key of a deleted
-- owner does not come back (STO-19).
-- Parameters: $1 the time now, $2 the end of the interval, $3 the last identifier of the
-- batch before or null, $4 the maximum count of rows.
SELECT
    k.id, k.owner_id, pr.kind, k.created_by, k.name, k.display_prefix,
    k.expires_at AS "expires_at!"
FROM pqauth_api_keys AS k
JOIN pqauth_principals AS pr ON pr.id = k.owner_id
WHERE k.expiry_notice_at IS NULL
    AND k.expires_at > $1 AND k.expires_at <= $2
    AND k.expires_at - k.created_at > $2::timestamptz - $1::timestamptz
    AND ($3::uuid IS NULL OR k.id > $3)
    AND pr.deleted_at IS NULL
ORDER BY k.id
LIMIT $4
