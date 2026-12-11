-- The fixture of the conformance suite: sets deleted_at of a user, and keeps all rows (STO-19).
-- Parameters: ? the time in Unix microseconds, ? the identifier of the user.
UPDATE pqauth_users SET deleted_at = ? WHERE id = ?
