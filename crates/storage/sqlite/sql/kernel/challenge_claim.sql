-- Claims a challenge with one conditional update (ARC-6, STO-3).
-- Exactly one caller changes the row. The count of affected rows tells the winner.
-- The statement does not claim a challenge of a deleted user (STO-19, STO-20).
-- The statement does not claim a challenge with a deny mark. A deny also consumes the challenge,
-- but a different program can write a mark with no consumed_at (SES-11, STO-3).
-- Parameters: ? the time now, ? the identifier, ? the time now.
UPDATE pqauth_challenges
SET consumed_at = ?
WHERE id = ?
    AND consumed_at IS NULL
    AND denied_after_sign_in IS NULL
    AND expires_at > ?
    AND (
        user_id IS NULL
        OR EXISTS (
            SELECT 1 FROM pqauth_principals AS pr
            WHERE pr.id = pqauth_challenges.user_id AND pr.deleted_at IS NULL
        )
    )
