-- The fixture of the corrupt row tests: reads the deny mark of a challenge (STO-3, SES-11).
-- Parameters: ? the identifier of the challenge.
SELECT denied_after_sign_in FROM pqauth_challenges WHERE id = ?
