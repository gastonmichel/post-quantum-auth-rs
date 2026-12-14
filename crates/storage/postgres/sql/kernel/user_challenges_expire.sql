-- Ends now each challenge of a user that has one purpose (CRD-4, CRD-5). The statement
-- changes only a challenge that does not expire before now.
-- Parameters: $1 the time now, $2 the user, $3 the purpose.
UPDATE pqauth_challenges
SET expires_at = $1
WHERE user_id = $2 AND purpose = $3 AND expires_at > $1
