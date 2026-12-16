-- Locks the row of a resource (OAP-11, STO-3). The statements after the lock see each change
-- that committed before.
-- Parameters: $1 the resource.
SELECT id FROM pqauth_oauth_resources WHERE id = $1 FOR UPDATE
