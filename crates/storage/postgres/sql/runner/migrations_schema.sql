-- Gives the schema that holds pqauth_migrations through the search path of this connection (STO-16).
-- Gives no row if the search path does not find the table.
-- Parameters: none.
SELECT n.nspname AS schema
FROM pg_class AS c
JOIN pg_namespace AS n ON n.oid = c.relnamespace
WHERE c.oid = to_regclass('pqauth_migrations')
