-- Writes one transport of a passkey (STO-11). The batch writes the passkey row first.
-- Parameters: ? the passkey, ? the transport.
INSERT INTO pqauth_passkey_transports (passkey_id, transport) VALUES (?, ?)
