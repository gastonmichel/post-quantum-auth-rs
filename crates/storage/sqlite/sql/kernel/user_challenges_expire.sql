-- Ends now each challenge of a user that has one purpose (CRD-4, CRD-5). The statement
-- changes only a challenge that does not expire before now.
-- Parameters: ? the time now, ? the user, ? the purpose, ? the time now.
UPDATE pqauth_challenges
SET expires_at = ?
WHERE user_id = ? AND purpose = ? AND expires_at > ?
