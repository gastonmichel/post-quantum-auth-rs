-- Locks the row of a principal that is not deleted (AKY-1, STO-19). The batch of
-- create_api_key runs it first. Thus two creations for one owner run one after the other,
-- and the second one counts the key of the first one.
-- Parameters: $1 the principal.
SELECT id FROM pqauth_principals WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE
