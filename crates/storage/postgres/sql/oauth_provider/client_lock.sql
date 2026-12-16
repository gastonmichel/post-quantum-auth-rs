-- Locks the row of a client (OAP-11, STO-3). The statements after the lock see each change that
-- committed before.
-- Parameters: $1 the client.
SELECT id FROM pqauth_oauth_clients WHERE id = $1 FOR UPDATE
