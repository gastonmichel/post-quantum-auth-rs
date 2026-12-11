-- Counts one wrong answer with one conditional update (ARC-6, CRY-7).
-- The update that reaches the limit also consumes the challenge.
-- Parameters: ? the time now, ? the identifier, ? the time now.
UPDATE pqauth_challenges
SET attempts = attempts + 1,
    consumed_at = CASE WHEN attempts + 1 >= max_attempts THEN ? ELSE consumed_at END
WHERE id = ?
    AND consumed_at IS NULL
    AND expires_at > ?
    AND attempts < max_attempts
