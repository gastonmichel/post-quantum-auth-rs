-- Locks a resource, only if it did not change after the feature read it (OAP-7, STO-3). The batch
-- locks the client first. No batch can change or delete the resource before the transaction
-- ends.
-- Parameters: $1 the resource, $2 the time of the last change that the feature read.
SELECT id FROM pqauth_oauth_resources WHERE id = $1 AND updated_at = $2 FOR SHARE
