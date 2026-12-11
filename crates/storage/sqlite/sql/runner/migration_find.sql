-- Gives the checksum of one applied migration, if a different run applied it (STO-7).
-- Parameters: ? the namespace, ? the version.
SELECT checksum
FROM pqauth_migrations
WHERE namespace = ? AND version = ?
