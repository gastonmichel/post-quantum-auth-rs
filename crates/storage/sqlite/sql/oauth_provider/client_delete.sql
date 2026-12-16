-- Deletes a client (OAP-11). The cascade deletes its lists (STO-14).
-- Parameters: ? the client.
DELETE FROM pqauth_oauth_clients WHERE id = ?
