-- Deletes the ban of a user, if the ban is in effect (ADM-2).
-- Parameters: $1 the user, $2 the time now.
DELETE FROM pqauth_bans
WHERE user_id = $1 AND (expires_at IS NULL OR expires_at > $2)
