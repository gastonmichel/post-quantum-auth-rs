-- Writes a recovery code that is not used (TFA-4).
-- Parameters: ? the identifier, ? the user, ? the key version of the MAC, ? the MAC,
-- ? created_at.
INSERT INTO pqauth_recovery_codes (id, user_id, mac_key_version, mac, created_at, used_at)
VALUES (?, ?, ?, ?, ?, NULL)
