-- Writes a pending TOTP factor (TFA-3). The statement replaces a pending factor of the
-- user, and it changes no active factor. Thus no row changes when the factor is active.
-- Parameters: $1 the user, $2 the enrollment, $3 the sealed secret, $4 its key version,
-- $5 the algorithm, $6 created_at.
INSERT INTO pqauth_totp (
    user_id, enrollment_id, secret, sealed_key_version, algorithm, status, last_step,
    created_at, confirmed_at
)
VALUES ($1, $2, $3, $4, $5, 'pending', NULL, $6, NULL)
ON CONFLICT (user_id) DO UPDATE SET
    enrollment_id = excluded.enrollment_id,
    secret = excluded.secret,
    sealed_key_version = excluded.sealed_key_version,
    algorithm = excluded.algorithm,
    last_step = NULL,
    created_at = excluded.created_at,
    confirmed_at = NULL
WHERE pqauth_totp.status = 'pending'
