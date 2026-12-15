-- Retires each signing key whose time in the key set ended (CRY-4, TOK-2).
-- Parameters: $1 the time.
UPDATE pqauth_signing_keys
SET state = 'retired'
WHERE state = 'retiring' AND remove_at <= $1
