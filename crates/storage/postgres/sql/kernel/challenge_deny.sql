-- Marks a challenge as denied and consumes it, with one conditional update (SES-11).
-- The first mark is true if a caller consumed the challenge before the deny. A later
-- update keeps the first mark. After the update, no claim wins.
-- Each SET expression reads the values of the row before the update.
-- Parameters: $1 the identifier, $2 the time now.
UPDATE pqauth_challenges
SET denied_after_sign_in = COALESCE(denied_after_sign_in, consumed_at IS NOT NULL),
    consumed_at = COALESCE(consumed_at, $2)
WHERE id = $1 AND expires_at > $2
RETURNING denied_after_sign_in AS "denied_after_sign_in!"
