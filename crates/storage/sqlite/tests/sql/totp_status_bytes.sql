-- The fixture of the corrupt row tests: writes the status of each TOTP factor from a blob (STO-3).
-- The CHECK constraint refuses an unknown status. Thus check_constraints_off.sql runs first.
-- Parameters: ? the status as a blob.
UPDATE pqauth_totp SET status = CAST(? AS TEXT)
