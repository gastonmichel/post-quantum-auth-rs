-- Writes a pending TOTP factor (TFA-3). The statement replaces a pending factor of the
-- user, and it changes no active factor. Thus no row changes when the factor is active.
-- Parameters: $1 the user, $2 the sealed secret, $3 its key version, $4 the algorithm,
-- $5 created_at.
INSERT INTO pqauth_totp (
    user_id, secret, sealed_key_version, algorithm, status, last_step, created_at,
    confirmed_at
)
VALUES ($1, $2, $3, $4, 'pending', NULL, $5, NULL)
ON CONFLICT (user_id) DO UPDATE SET
    secret = excluded.secret,
    sealed_key_version = excluded.sealed_key_version,
    algorithm = excluded.algorithm,
    last_step = NULL,
    created_at = excluded.created_at,
    confirmed_at = NULL
WHERE pqauth_totp.status = 'pending'
