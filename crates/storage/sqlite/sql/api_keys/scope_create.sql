-- Writes one scope of an API key (AKY-1, STO-11). The batch writes the key row first, in the
-- same transaction.
-- Parameters: ? the key, ? the scope.
INSERT INTO pqauth_api_key_scopes (api_key_id, scope) VALUES (?, ?)
