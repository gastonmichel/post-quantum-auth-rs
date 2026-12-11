-- Gives the checksum of one applied migration, if a different run applied it (STO-7).
-- Parameters: $1 the namespace, $2 the version.
SELECT checksum
FROM pqauth_migrations
WHERE namespace = $1 AND version = $2
