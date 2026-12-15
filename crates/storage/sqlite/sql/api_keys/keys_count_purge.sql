-- Counts the API keys that a purge of a user removes (AKY-3, STO-2, STO-19). The purge keeps
-- a key that the user made for a different owner.
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "keys!: i64" FROM pqauth_api_keys WHERE owner_id = ?
