-- Writes the transports of a passkey, one row for each value of the array (STO-11). The
-- batch writes the passkey row first, in the same transaction.
-- Parameters: $1 the passkey, $2 the transports.
INSERT INTO pqauth_passkey_transports (passkey_id, transport)
SELECT $1, transport FROM unnest($2::text[]) AS given (transport)
