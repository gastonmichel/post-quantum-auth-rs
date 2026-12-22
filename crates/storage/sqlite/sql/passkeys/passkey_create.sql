-- Writes a passkey of a user (PKY-4). A passkey with the same credential identifier stops the
-- write with no error. Then the statement changes no row. A duplicate identifier and a value
-- that a CHECK refuses are errors.
-- Parameters: ? the passkey, ? the user, ? the credential identifier, ? the COSE public key,
-- ? the COSE algorithm, ? the signature counter, ? the user verification at the registration,
-- ? the backup-eligible flag, ? the backed-up flag, ? the AAGUID, ? the name, ? the time of
-- creation, ? the time of the last use or null.
INSERT INTO pqauth_passkeys (
    id, user_id, credential_id, public_key, algorithm, sign_count, user_verified_at_registration,
    backup_eligible, backed_up, aaguid, name, created_at, last_used_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (credential_id) DO NOTHING
