-- The fixture of the migration tests: records a migration and does not apply its file (STO-2, STO-7).
-- Parameters: $1 the namespace, $2 the version, $3 the checksum, $4 the time.
INSERT INTO pqauth_migrations (namespace, version, checksum, applied_at)
VALUES ($1, $2, $3, $4)
