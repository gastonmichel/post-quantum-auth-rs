-- Locks the resources that a client names, in the sequence of their identifiers (OAP-11, STO-3).
-- No batch can delete one of them before the transaction ends. An unknown resource has no row.
-- Parameters: $1 the resources.
SELECT id FROM pqauth_oauth_resources WHERE id = ANY($1::uuid[]) ORDER BY id FOR KEY SHARE
