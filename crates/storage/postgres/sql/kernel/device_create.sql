-- Writes a new known device (SES-10).
-- Parameters: $1 the identifier, $2 the user, $3 the token digest, $4 the label,
-- $5 the client address as text, $6 the time of creation, $7 the time of the last use,
-- $8 the expiry, $9 the "skip second factor until" time.
INSERT INTO pqauth_devices (
    id, user_id, token_digest, label, ip, created_at, last_used_at, expires_at,
    skip_second_factor_until
)
VALUES ($1, $2, $3, $4, $5::text::inet, $6, $7, $8, $9)
