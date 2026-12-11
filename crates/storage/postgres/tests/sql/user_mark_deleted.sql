-- The fixture of the conformance suite: sets deleted_at of a user, and keeps all rows (STO-19).
-- Parameters: $1 the identifier of the user, $2 the time.
UPDATE pqauth_users SET deleted_at = $2 WHERE id = $1
