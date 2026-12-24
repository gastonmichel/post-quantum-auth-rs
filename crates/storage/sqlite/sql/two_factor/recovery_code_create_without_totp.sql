-- Writes a recovery code that is not used, for a user with no active TOTP factor (PKY-12,
-- TFA-4). The batch that writes the choice of a passkey runs it.
-- Parameters: ? the identifier, ? the user, ? the key version of the MAC, ? the MAC,
-- ? created_at, ? the user.
INSERT INTO pqauth_recovery_codes (id, user_id, mac_key_version, mac, created_at, used_at)
SELECT ?, ?, ?, ?, ?, NULL
WHERE NOT EXISTS (
    SELECT 1 FROM pqauth_totp AS t WHERE t.user_id = ? AND t.status = 'active'
)
