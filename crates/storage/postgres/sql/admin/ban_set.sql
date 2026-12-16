-- Writes the ban of a user (ADM-2). A new ban replaces the ban before.
-- Parameters: $1 the user, $2 the reason, $3 the administrator or null, $4 the time of the
-- ban, $5 the end time or null.
INSERT INTO pqauth_bans (user_id, reason, banned_by, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (user_id) DO UPDATE SET
    reason = excluded.reason,
    banned_by = excluded.banned_by,
    created_at = excluded.created_at,
    expires_at = excluded.expires_at
