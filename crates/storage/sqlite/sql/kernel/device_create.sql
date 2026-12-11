-- Writes a new known device (SES-10).
-- Parameters: ? the identifier, ? the user, ? the token digest, ? the label,
-- ? the client address as text, ? the time of creation, ? the time of the last use,
-- ? the expiry, ? the "skip second factor until" time.
INSERT INTO pqauth_devices (
    id, user_id, token_digest, label, ip, created_at, last_used_at, expires_at,
    skip_second_factor_until
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
