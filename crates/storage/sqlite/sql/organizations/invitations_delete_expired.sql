-- Deletes invitations that expired a long time ago, at most a limit of rows (ORG-3, STO-9). The
-- cascade deletes their roles (STO-14). The outer condition examines each row again, as the
-- Postgres statement does.
-- Parameters: ? the latest expiry time two times, ? the maximum count of rows.
DELETE FROM pqauth_invitations
WHERE expires_at <= ?
    AND id IN (SELECT id FROM pqauth_invitations WHERE expires_at <= ? LIMIT ?)
