-- Records one migration in the transaction that applies it (STO-7).
-- Parameters: $1 the namespace, $2 the version, $3 the checksum, $4 the time of the clock port.
INSERT INTO pqauth_migrations (namespace, version, checksum, applied_at)
VALUES ($1, $2, $3, $4)
