-- Deletes expired challenges, at most a limit of rows (STO-9, ARC-6). The cascade
-- deletes the flow row of each challenge (STO-12, STO-14).
-- Parameters: $1 the time now, $2 the maximum count of rows.
DELETE FROM pqauth_challenges
WHERE id IN (
    SELECT id FROM pqauth_challenges
    WHERE expires_at <= $1
    LIMIT $2
)
