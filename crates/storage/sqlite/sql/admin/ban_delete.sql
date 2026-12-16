-- Deletes the ban of a user, if the ban is in effect (ADM-2).
-- Parameters: ? the user, ? the time now.
DELETE FROM pqauth_bans
WHERE user_id = ? AND (expires_at IS NULL OR expires_at > ?)
