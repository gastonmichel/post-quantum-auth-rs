-- Records one migration in the transaction that applies it (STO-7).
-- Parameters: ? the namespace, ? the version, ? the checksum,
-- ? the time of the clock port in Unix microseconds.
INSERT INTO pqauth_migrations (namespace, version, checksum, applied_at)
VALUES (?, ?, ?, ?)
