-- The fixture of the corrupt row tests: writes the deny mark of a challenge (STO-3, SES-11).
-- The CHECK constraint refuses a mark that is not 0 or 1. Thus check_constraints_off.sql runs
-- first.
-- Parameters: ? the mark, ? the identifier of the challenge.
UPDATE pqauth_challenges SET denied_after_sign_in = ? WHERE id = ?
