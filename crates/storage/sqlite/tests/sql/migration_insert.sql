-- The fixture of the migration tests: records a migration and does not apply its file (STO-2, STO-7).
-- Parameters: ? the namespace, ? the version, ? the checksum, ? the time in Unix microseconds.
INSERT INTO pqauth_migrations (namespace, version, checksum, applied_at)
VALUES (?, ?, ?, ?)
