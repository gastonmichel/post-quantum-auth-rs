-- Claims a challenge with one conditional update (ARC-6, STO-3).
-- Exactly one caller changes the row. The count of affected rows tells the winner.
-- The statement does not claim a challenge of a deleted user (STO-19, STO-20).
-- Parameters: ? the time now, ? the identifier, ? the time now.
UPDATE pqauth_challenges
SET consumed_at = ?
WHERE id = ?
    AND consumed_at IS NULL
    AND expires_at > ?
    AND (
        user_id IS NULL
        OR EXISTS (
            SELECT 1 FROM pqauth_principals AS pr
            WHERE pr.id = pqauth_challenges.user_id AND pr.deleted_at IS NULL
        )
    )
