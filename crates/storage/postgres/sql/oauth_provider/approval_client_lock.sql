-- Locks a client, only if it did not change after the feature read it (OAP-7, STO-3). No batch
-- can change or delete the client before the transaction ends.
-- Parameters: $1 the client, $2 the time of the last change that the feature read.
SELECT id FROM pqauth_oauth_clients WHERE id = $1 AND updated_at = $2 FOR SHARE
