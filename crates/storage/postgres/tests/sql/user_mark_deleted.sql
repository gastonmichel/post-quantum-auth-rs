-- The fixture of the conformance suite: sets deleted_at of the principal of a user, and keeps all rows (STO-19, STO-20).
-- Parameters: $1 the identifier of the user, $2 the time.
UPDATE pqauth_principals SET deleted_at = $2 WHERE id = $1
