-- Counts the API keys that a purge of a user or an organization removes (AKY-3, STO-2,
-- STO-19). The purge keeps a key that the user made for a different owner.
-- The statement of the owner first finds the deleted owner.
-- Parameters: ? the identifier of the owner.
SELECT count(*) AS "keys!: i64" FROM pqauth_api_keys WHERE owner_id = ?
