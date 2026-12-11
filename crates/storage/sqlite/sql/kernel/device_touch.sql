-- Writes a use of a known device: the time, the expiry and the address (SES-11).
-- Parameters: ? the time of the use, ? the expiry, ? the client address as text,
-- ? the identifier.
UPDATE pqauth_devices
SET last_used_at = ?, expires_at = ?, ip = ?
WHERE id = ?
