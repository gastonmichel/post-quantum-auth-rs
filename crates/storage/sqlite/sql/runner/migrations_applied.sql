-- Gives the migrations that the database got (STO-7).
-- Parameters: none.
SELECT namespace, version, checksum
FROM pqauth_migrations
ORDER BY namespace, version
