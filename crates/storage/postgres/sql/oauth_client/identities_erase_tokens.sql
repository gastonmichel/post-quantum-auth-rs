-- Erases the sealed tokens of each identity of a user (OAC-6, STO-19). The batch of
-- delete_user runs it. The identities stay for a restore.
-- Parameters: $1 the user.
UPDATE pqauth_identities
SET access_token_sealed = NULL, refresh_token_sealed = NULL, sealed_key_version = NULL,
    access_expires_at = NULL, refresh_lease_until = NULL
WHERE user_id = $1
