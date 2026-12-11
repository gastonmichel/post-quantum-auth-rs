-- Ends a challenge now with one conditional update (SES-11).
-- Exactly one caller changes the row. The count of affected rows tells the winner.
-- The statement does not examine consumed_at.
-- Parameters: ? the time now, ? the identifier, ? the time now.
UPDATE pqauth_challenges
SET expires_at = ?
WHERE id = ? AND expires_at > ?
