-- The fixture of the conformance suite: sets deleted_at of the principal of a user, and keeps all rows (STO-19, STO-20).
-- Parameters: ? the time in Unix microseconds, ? the identifier of the user.
UPDATE pqauth_principals SET deleted_at = ? WHERE id = ?
