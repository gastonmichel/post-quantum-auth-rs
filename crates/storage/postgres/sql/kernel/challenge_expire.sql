-- Ends a challenge now with one conditional update (SES-11).
-- Exactly one caller changes the row. The count of affected rows tells the winner.
-- The statement does not examine consumed_at.
-- Parameters: $1 the identifier, $2 the time now.
UPDATE pqauth_challenges
SET expires_at = $2
WHERE id = $1 AND expires_at > $2
