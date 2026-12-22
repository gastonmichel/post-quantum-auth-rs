-- Writes a passkey of a user (PKY-4). A passkey with the same credential identifier stops the
-- write with no error. Then the statement changes no row. A duplicate identifier and a value
-- that a CHECK refuses are errors.
-- Parameters: $1 the passkey, $2 the user, $3 the credential identifier, $4 the COSE public
-- key, $5 the COSE algorithm, $6 the signature counter, $7 the user verification at the
-- registration, $8 the backup-eligible flag, $9 the backed-up flag, $10 the AAGUID, $11 the
-- name, $12 the time of creation, $13 the time of the last use or null.
INSERT INTO pqauth_passkeys (
    id, user_id, credential_id, public_key, algorithm, sign_count, user_verified_at_registration,
    backup_eligible, backed_up, aaguid, name, created_at, last_used_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
ON CONFLICT (credential_id) DO NOTHING
