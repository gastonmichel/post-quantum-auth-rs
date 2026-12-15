-- Writes a recovery code that is not used (TFA-4).
-- Parameters: $1 the identifier, $2 the user, $3 the key version of the MAC, $4 the MAC,
-- $5 created_at.
INSERT INTO pqauth_recovery_codes (id, user_id, mac_key_version, mac, created_at, used_at)
VALUES ($1, $2, $3, $4, $5, NULL)
