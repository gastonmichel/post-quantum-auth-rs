-- Counts the scope rows of the API keys that a purge of a user or an organization removes
-- (STO-2, STO-19).
-- The statement of the owner first finds the deleted owner.
-- Parameters: ? the identifier of the owner.
SELECT count(*) AS "scopes!: i64"
FROM pqauth_api_key_scopes AS s
JOIN pqauth_api_keys AS k ON k.id = s.api_key_id
WHERE k.owner_id = ?
