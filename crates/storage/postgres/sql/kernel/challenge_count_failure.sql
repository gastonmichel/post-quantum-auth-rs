-- Counts one wrong answer with one conditional update (ARC-6, CRY-7).
-- The update that reaches the limit also consumes the challenge.
-- The statement counts nothing for a challenge of a deleted user (STO-19, STO-20).
-- Parameters: $1 the identifier, $2 the time now.
UPDATE pqauth_challenges
SET attempts = attempts + 1,
    consumed_at = CASE WHEN attempts + 1 >= max_attempts THEN $2 ELSE consumed_at END
WHERE id = $1
    AND consumed_at IS NULL
    AND expires_at > $2
    AND attempts < max_attempts
    AND (
        user_id IS NULL
        OR EXISTS (
            SELECT 1 FROM pqauth_principals AS pr
            WHERE pr.id = pqauth_challenges.user_id AND pr.deleted_at IS NULL
        )
    )
