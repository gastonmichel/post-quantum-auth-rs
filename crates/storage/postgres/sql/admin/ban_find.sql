-- Finds the ban of a user that is in effect (ADM-2).
-- Parameters: $1 the user, $2 the time now.
SELECT reason, banned_by, created_at, expires_at
FROM pqauth_bans
WHERE user_id = $1 AND (expires_at IS NULL OR expires_at > $2)
