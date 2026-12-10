-- Claims a challenge with one conditional update (ARC-6, STO-3).
-- Exactly one caller changes the row. The count of affected rows tells the winner.
-- Parameters: $1 the identifier, $2 the time now.
UPDATE pqauth_challenges
SET consumed_at = $2
WHERE id = $1 AND consumed_at IS NULL AND expires_at > $2
