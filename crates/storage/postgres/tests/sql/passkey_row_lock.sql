-- The fixture of the race tests: locks the row of a passkey until the transaction ends
-- (PKY-4).
-- Parameters: $1 the identifier of the passkey.
SELECT id FROM pqauth_passkeys WHERE id = $1 FOR UPDATE
