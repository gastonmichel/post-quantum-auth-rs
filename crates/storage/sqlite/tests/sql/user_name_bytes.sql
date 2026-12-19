-- The fixture of the corrupt row tests: writes the name of a user from a blob (STO-3). Thus a
-- test can write a name that is not UTF-8. pqauth does not write such a value.
-- Parameters: ? the name as a blob, ? the user.
UPDATE pqauth_users SET name = CAST(? AS TEXT) WHERE id = ?
