-- Locks the row of a known device until the transaction ends.
-- Parameters: $1 the identifier of the device.
SELECT id FROM pqauth_devices WHERE id = $1 FOR UPDATE
