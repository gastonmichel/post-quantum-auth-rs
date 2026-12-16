-- Finds the ban of a user that is in effect (ADM-2).
-- Parameters: ? the user, ? the time now.
SELECT reason, banned_by, created_at, expires_at
FROM pqauth_bans
WHERE user_id = ? AND (expires_at IS NULL OR expires_at > ?)
