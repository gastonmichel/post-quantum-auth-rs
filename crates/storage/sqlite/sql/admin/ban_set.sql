-- Writes the ban of a user (ADM-2). A new ban replaces the ban before.
-- Parameters: ? the user, ? the reason, ? the administrator or null, ? the time of the
-- ban, ? the end time or null.
INSERT INTO pqauth_bans (user_id, reason, banned_by, created_at, expires_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (user_id) DO UPDATE SET
    reason = excluded.reason,
    banned_by = excluded.banned_by,
    created_at = excluded.created_at,
    expires_at = excluded.expires_at
