-- Writes a use of a known device: the time, the expiry and the address (SES-11).
-- Parameters: $1 the identifier, $2 the time of the use, $3 the expiry, $4 the client address as text.
UPDATE pqauth_devices
SET last_used_at = $2, expires_at = $3, ip = $4::text::inet
WHERE id = $1
