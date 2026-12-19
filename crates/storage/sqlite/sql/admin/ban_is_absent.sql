-- Gives a row if a user has no ban in effect (ADM-1, ADM-2, STO-3). It is the guard for the
-- administrator of a change.
-- Parameters: ? the user, ? the time now.
SELECT 1 AS "absent!: i64"
WHERE NOT EXISTS (
    SELECT 1 FROM pqauth_bans
    WHERE user_id = ? AND (expires_at IS NULL OR expires_at > ?)
)
